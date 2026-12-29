//! A request of an Agent that Infra cannot read, for a session, for work and for a renewal.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::session::Session;
use super::{AT_ONCE, RENEWAL, REPORT, SESSION, Site, WORK, assert_held, renewed};
use crate::history::entries;
use crate::{TestResult, refusal, refused};

/// The longest request of an Agent, without its head.
const LIMIT: usize = 1024;

/// A good request of this length. The Server ignores the field that it does not know.
fn padded(session: &Session, length: usize) -> TestResult<String> {
    let mut request: Value = serde_json::from_str(&session.body())?;
    request["padding"] = json!("");
    let padding = "x".repeat(length - request.to_string().len());
    request["padding"] = json!(padding);
    Ok(request.to_string())
}

#[tokio::test]
async fn container_a_request_of_an_agent_that_infra_cannot_read_is_refused() -> TestResult {
    let mut site = Site::start("unreadable_work").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let written = entries(&site.infra).await?;
    // Each one but the wrong part is good, so that only this part can be the cause.
    let with = |change: &str, value: Value| -> TestResult<String> {
        let mut request: Value = serde_json::from_str(&shown.body())?;
        request[change] = value;
        Ok(request.to_string())
    };
    let without = |field: &str| -> TestResult<String> {
        let mut request: Value = serde_json::from_str(&shown.body())?;
        request.as_object_mut().ok_or("no object")?.remove(field);
        Ok(request.to_string())
    };
    for path in [SESSION, WORK, RENEWAL] {
        let too_long = padded(&shown.session, LIMIT + 1)?;
        assert_eq!(too_long.len(), LIMIT + 1);
        for (name, body) in [
            ("no body", String::new()),
            ("no JSON", "protocol_version=1".to_owned()),
            ("half of a request", shown.body().replace('}', "")),
            ("no version", without("protocol_version")?),
            ("version 0", with("protocol_version", json!(0))?),
            ("version -1", with("protocol_version", json!(-1))?),
            (
                "a version that is a text",
                with("protocol_version", json!("1"))?,
            ),
            (
                "a version that is null",
                with("protocol_version", json!(null))?,
            ),
            ("the value without its name", "[1]".to_owned()),
            ("only the version", "1".to_owned()),
            ("above 1 KiB", too_long),
        ] {
            let begin = Instant::now();
            let answer = site.ask(Some(&shown), ["POST", path], &body).await?;
            let expected = refused(400, "invalid_request");
            assert_eq!(refusal(&answer), expected, "{path}: {name}");
            let time = begin.elapsed();
            assert!(time < AT_ONCE, "{path}: {name} waited for {time:?}");
        }
    }
    assert_eq!(entries(&site.infra).await?, written, "a refusal");

    // The limits from the good side. A newer Agent can say more, and its version is above 1.
    let mut waiting = Vec::new();
    for change in ["the longest", "newer", "good"] {
        let body = || match change {
            "the longest" => padded(&shown.session, LIMIT),
            "newer" => {
                let mut newer: Value = serde_json::from_str(&shown.body())?;
                newer["protocol_version"] = json!(2);
                newer["load"] = json!([0.5]);
                Ok(newer.to_string())
            }
            _ => Ok(shown.body()),
        };
        let answer = site.ask(Some(&shown), ["POST", RENEWAL], &body()?).await?;
        renewed(&answer)?;
        waiting.push(site.begin(Some(&shown), ["POST", WORK], &body()?).await?);
    }
    assert_held(&mut waiting, Duration::from_secs(1)).await?;
    drop(waiting);
    site.stop().await
}

/// Else somebody who has the key leaves the session out, and nobody ever sees the second Agent.
#[tokio::test]
async fn container_a_request_without_a_good_session_and_number_is_refused() -> TestResult {
    let mut site = Site::start("no_session").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let above = json!(9_223_372_036_854_775_808_u64);
    let written = entries(&site.infra).await?;
    let wrong = [
        ("session_id", None),
        ("session_id", Some(json!("no UUID"))),
        ("session_id", Some(json!(""))),
        ("session_id", Some(json!(null))),
        ("session_id", Some(json!(1))),
        ("request_number", None),
        ("request_number", Some(json!(0))),
        ("request_number", Some(json!(-1))),
        ("request_number", Some(json!(1.5))),
        ("request_number", Some(json!("7"))),
        ("request_number", Some(json!(null))),
        ("request_number", Some(above)),
    ];
    for path in [SESSION, WORK, RENEWAL, REPORT] {
        for (field, value) in &wrong {
            let good = if path == REPORT {
                super::report::good(&agent)
            } else {
                serde_json::from_str(&shown.body())?
            };
            let mut request = good;
            let fields = request.as_object_mut().ok_or("no object")?;
            match value {
                Some(value) => fields.insert((*field).to_owned(), value.clone()),
                None => fields.remove(*field),
            };
            let request = request.to_string();
            let answer = site.ask(Some(&shown), ["POST", path], &request).await?;
            let expected = refused(400, "invalid_request");
            assert_eq!(refusal(&answer), expected, "{path}: {field} {value:?}");
        }
    }
    assert_eq!(entries(&site.infra).await?, written, "a conflict");
    // The highest number is a good one. It comes last, because no other one is above it.
    let highest = shown.session.body_with(i64::MAX);
    let answer = site.ask(Some(&shown), ["POST", RENEWAL], &highest).await?;
    renewed(&answer)?;
    site.stop().await
}
