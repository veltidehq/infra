//! A request of an Agent that Infra cannot read, for work and for a renewal.

use std::time::{Duration, Instant};

use serde_json::json;

use super::{AT_ONCE, RENEWAL, Site, WORK, assert_held, body, renewed};
use crate::history::entries;
use crate::{TestResult, refusal, refused};

/// The longest request of an Agent, without its head.
const LIMIT: usize = 1024;

/// A good request of this length. The Server ignores the field that it does not know.
fn padded(length: usize) -> String {
    let around = json!({"protocol_version": 1, "padding": ""}).to_string();
    let padding = "x".repeat(length - around.len());
    json!({"protocol_version": 1, "padding": padding}).to_string()
}

#[tokio::test]
async fn container_a_request_of_an_agent_that_infra_cannot_read_is_refused() -> TestResult {
    let mut site = Site::start("unreadable_work").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let (longest, too_long) = (padded(LIMIT), padded(LIMIT + 1));
    assert_eq!((longest.len(), too_long.len()), (LIMIT, LIMIT + 1));
    let written = entries(&site.infra).await?;
    for path in [WORK, RENEWAL] {
        for (name, body) in [
            ("no body", ""),
            ("no JSON", "protocol_version=1"),
            ("half of a request", r#"{"protocol_version":1"#),
            ("no version", "{}"),
            ("version 0", r#"{"protocol_version":0}"#),
            ("version -1", r#"{"protocol_version":-1}"#),
            ("a version that is a text", r#"{"protocol_version":"1"}"#),
            ("a version that is null", r#"{"protocol_version":null}"#),
            ("the value without its name", "[1]"),
            ("only the version", "1"),
            ("above 1 KiB", too_long.as_str()),
        ] {
            let begin = Instant::now();
            let answer = site.ask(Some(&shown), ["POST", path], body).await?;
            let expected = refused(400, "invalid_request");
            assert_eq!(refusal(&answer), expected, "{path}: {name}");
            let time = begin.elapsed();
            assert!(time < AT_ONCE, "{path}: {name} waited for {time:?}");
        }
    }
    assert_eq!(entries(&site.infra).await?, written, "a refusal");

    // The limits from the good side. A newer Agent can say more, and its version is above 1.
    let newer = json!({"protocol_version": 2, "load": [0.5]}).to_string();
    let mut waiting = Vec::new();
    for body in [longest, newer, body()] {
        let answer = site.ask(Some(&shown), ["POST", RENEWAL], &body).await?;
        renewed(&answer)?;
        waiting.push(site.begin(Some(&shown), ["POST", WORK], &body).await?);
    }
    assert_held(&mut waiting, Duration::from_secs(1)).await?;
    drop(waiting);
    site.stop().await
}
