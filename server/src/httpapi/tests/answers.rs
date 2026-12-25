//! The JSON of the Server has the fields and the values of `api/openapi.yaml`.

use super::contract::openapi;
use super::*;

/// Says where `value` is not what `schema` says. It knows only the parts of a schema that the contract uses.
fn compare(schema: &Value, value: &Value, place: &str) -> Result<(), String> {
    let has_type = match schema["type"].as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("boolean") => value.is_boolean(),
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
        compare(&schema["items"], item, &format!("{place}[]"))?;
    }
    let (Some(declared), Some(fields)) = (schema["properties"].as_object(), value.as_object())
    else {
        return Ok(());
    };
    let required = schema["required"].as_array().ok_or("no required fields")?;
    if fields.len() != declared.len() || required.len() != declared.len() {
        return Err(format!("{place} has other fields: {value}"));
    }
    for (name, schema) in declared {
        let field = fields.get(name).ok_or(format!("{place} has no {name}"))?;
        compare(schema, field, &format!("{place}.{name}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn each_answer_has_the_fields_of_its_schema() {
    let contract: Value = serde_yaml::from_str(&openapi::file().unwrap()).unwrap();
    let schemas = &contract["components"]["schemas"];
    for (name, example) in access::answer_examples() {
        compare(&schemas[name], &example, name).unwrap();
    }
    for error in [
        Error::NoDatabase,
        Error::NoLock,
        Error::WrongOrigin,
        Error::NotFound,
        Error::MethodNotAllowed,
        Error::Forbidden,
        Error::SignInTooOld,
        Error::Session(access::Error::InvalidRequest),
        Error::Session(access::Error::SignedOut),
        Error::Session(access::Error::SignInRefused),
        Error::Session(access::Error::TooManyAttempts { seconds: 1 }),
        Error::Session(access::Error::Database("a cause for the log".to_owned())),
    ] {
        let (_, body) = read(error.into_response()).await;
        assert!(!body.contains("a cause for the log"), "{body}");
        let body = serde_json::from_str(&body).unwrap();
        compare(&schemas["Error"], &body, "Error").unwrap();
    }
}
