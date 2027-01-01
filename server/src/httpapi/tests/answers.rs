//! The JSON of the Server has the fields and the values of `api/openapi.yaml`.

use super::contract::openapi;
use super::*;

const SCHEMAS: &str = "#/components/schemas/";

/// Says where `value` is not what `schema` says. It knows only the parts of a schema that the contract uses.
/// `schemas` has the ones that a `$ref` names.
fn compare(schemas: &Value, schema: &Value, value: &Value, place: &str) -> Result<(), String> {
    if let Some(address) = schema["$ref"].as_str() {
        let name = address.strip_prefix(SCHEMAS).unwrap_or_default();
        let schema = schemas.get(name).ok_or(format!("no schema {address}"))?;
        return compare(schemas, schema, value, place);
    }
    // `[string, "null"]` is a text that can be absent.
    let types = schema["type"].as_array();
    let can_be_null = types.is_some_and(|types| types.contains(&json!("null")));
    if can_be_null && value.is_null() {
        return Ok(());
    }
    let one_type = match types.map(Vec::as_slice) {
        Some([one, null]) if can_be_null && *null == json!("null") => one,
        _ => &schema["type"],
    };
    let has_type = match one_type.as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("boolean") => value.is_boolean(),
        Some("integer") => value.is_i64() || value.is_u64(),
        Some("number") => value.is_number(),
        other => {
            return Err(format!(
                "{place}: this test does not know the type {other:?}"
            ));
        }
    };
    let in_enum = schema["enum"]
        .as_array()
        .is_none_or(|values| values.contains(value));
    if !has_type || !in_enum {
        return Err(format!("{place} is {value}"));
    }
    for item in value.as_array().into_iter().flatten() {
        compare(schemas, &schema["items"], item, &format!("{place}[]"))?;
    }
    let (Some(declared), Some(fields)) = (schema["properties"].as_object(), value.as_object())
    else {
        return Ok(());
    };
    let required = schema["required"].as_array().ok_or("no required fields")?;
    if fields.len() != declared.len() || required.len() != declared.len() {
        return Err(format!("{place} has other fields: {value}"));
    }
    if let Some(unknown) = required.iter().find(|name| !is_name_of(declared, name)) {
        return Err(format!("{place} requires {unknown}, which is no field"));
    }
    for (name, schema) in declared {
        let field = fields.get(name).ok_or(format!("{place} has no {name}"))?;
        compare(schemas, schema, field, &format!("{place}.{name}"))?;
    }
    Ok(())
}

fn is_name_of(declared: &serde_json::Map<String, Value>, name: &Value) -> bool {
    name.as_str()
        .is_some_and(|name| declared.contains_key(name))
}

#[test]
fn a_required_name_that_is_no_field_fails_the_comparison() {
    let schema = |required: Value| json!({"type": "object", "required": required, "properties": {"code": {"type": "string"}}});
    let value = json!({"code": "a-code"});
    let none = json!({});
    compare(&none, &schema(json!(["code"])), &value, "Planted").unwrap();
    let problem = compare(&none, &schema(json!(["cod"])), &value, "Planted").unwrap_err();
    assert_eq!(problem, "Planted requires \"cod\", which is no field");
}

#[test]
fn only_a_field_that_can_be_null_accepts_null() {
    let schemas = json!({"Word": {"type": "string", "enum": ["one"]}});
    let check = |schema: Value, value: Value| compare(&schemas, &schema, &value, "Planted").is_ok();
    let optional = json!({"type": ["string", "null"]});
    assert!(check(optional.clone(), json!(null)));
    assert!(check(optional.clone(), json!("a text")));
    assert!(!check(optional, json!(true)));
    assert!(!check(json!({"type": "string"}), json!(null)));
    let named = json!({"$ref": "#/components/schemas/Word"});
    assert!(check(named.clone(), json!("one")));
    assert!(!check(named, json!("two")));
    assert!(!check(
        json!({"$ref": "#/components/schemas/Wrd"}),
        json!("one")
    ));
}

#[tokio::test]
async fn each_answer_has_the_fields_of_its_schema() {
    let contract: Value = serde_yaml::from_str(&openapi::file().unwrap()).unwrap();
    let schemas = &contract["components"]["schemas"];
    let examples = access::answer_examples().into_iter();
    let examples = examples.chain(history::answer_examples());
    let examples = examples.chain(machines::answer_examples());
    let examples = examples.chain(vulndata::answer_examples());
    let examples = examples.chain(list_of_machines::answer_examples());
    let examples = examples.chain(findings::answer_examples());
    for (name, example) in examples.chain(inventory::answer_examples()) {
        compare(schemas, &schemas[name], &example, name).unwrap();
    }
    let errors = [
        Error::NoDatabase,
        Error::NoLock,
        Error::WrongOrigin,
        Error::NotFound,
        Error::MethodNotAllowed,
        Error::Forbidden(Person::LocalAccount),
        Error::SignInTooOld(Person::LocalAccount),
        Error::Session(access::Error::InvalidRequest),
        Error::Session(access::Error::SignedOut),
        Error::Session(access::Error::SignInRefused),
        Error::Session(access::Error::NoPassword),
        Error::Session(access::Error::TooManyAttempts { seconds: 1 }),
        Error::Session(access::Error::Database("a cause for the log".to_owned())),
        Error::Session(access::Error::NoTables),
        Error::Session(access::Error::Random),
        Error::Session(access::Error::Hashing),
        Error::Session(access::Error::History(history::Error::NotWritten)),
    ]
    .map(Error::into_response);
    let of_the_history = [
        history::Error::InvalidRequest,
        history::Error::NoTables,
        history::Error::Database("a cause for the log".to_owned()),
    ]
    .map(history::Error::into_response);
    let of_the_machines = [
        machines::Error::InvalidRequest,
        machines::Error::EndNotPermitted,
        machines::Error::NoProof,
        machines::Error::OtherMachine,
        machines::Error::MasterKeyDoesNotFit,
        machines::Error::NoIdentity,
        machines::Error::Database("a cause for the log".to_owned()),
        machines::Error::Random,
        machines::Error::Certificate,
        machines::Error::Encryption(crate::secrets::Error::Encryption),
        machines::Error::History(history::Error::NotWritten),
    ]
    .map(machines::Error::into_response);
    let of_the_inventory = [
        inventory::Error::NoMachine,
        inventory::Error::Machines(machines::Error::Random),
        inventory::Error::Database("a cause for the log".to_owned()),
    ]
    .map(inventory::Error::into_response);
    let of_the_findings = [
        findings::Error::InvalidRequest,
        findings::Error::NoMachine,
        findings::Error::NoVulnerability,
        findings::Error::NoAcceptance,
        findings::Error::EndNotPermitted,
        findings::Error::Machines(machines::Error::Random),
        findings::Error::Inventory(inventory::Error::NoMachine),
        findings::Error::Database("a cause for the log".to_owned()),
    ]
    .map(findings::Error::into_response);
    let answers = errors.into_iter().chain(of_the_history);
    let answers = answers.chain(of_the_findings);
    let answers = answers.chain(of_the_inventory);
    let of_the_data = [
        vulndata::Error::Database("a cause for the log".to_owned()),
        vulndata::Error::Failed("a cause for the log".to_owned()),
        vulndata::Error::NoId,
    ]
    .map(vulndata::Error::into_response);
    let answers = answers.chain(of_the_data);
    for answer in answers.chain(of_the_machines) {
        let (_, body) = read(answer).await;
        assert!(!body.contains("a cause for the log"), "{body}");
        let body = serde_json::from_str(&body).unwrap();
        compare(schemas, &schemas["Error"], &body, "Error").unwrap();
    }
}
