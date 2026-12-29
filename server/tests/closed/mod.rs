//! What Infra refuses before an operation runs: another origin, an unknown address, a wrong method, no session.

use serde_json::json;

use super::{
    CURRENT, FAILURES, METHODS, SESSION_ROWS, SESSIONS, TestResult, refusal, refused, secrets,
    signed_in_browser,
};
use crate::contract;
use crate::joining::address_of;
use crate::running_infra::Infra;

#[tokio::test]
async fn container_only_the_own_origin_can_change_something() -> TestResult {
    let infra = Infra::start("origin").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;

    let own = infra.url.as_str();
    let evil = "https://evil.example";
    let other_name = own.replace("127.0.0.1", "localhost");
    let other_scheme = own.replace("http://", "https://");
    let longer = format!("{own}.evil.example");
    let other_sites: [&[&str]; 9] = [
        &[],
        &["null"],
        &[evil],
        &[&other_name],
        &[&other_scheme],
        &[&longer],
        &[own, evil],
        &[evil, own],
        &[own, own],
    ];
    let good = json!({ "password": password }).to_string();
    for origins in other_sites {
        let sign_out = browser.send("DELETE", CURRENT, origins).await?;
        assert_eq!(
            refusal(&sign_out),
            refused(403, "wrong_origin"),
            "{origins:?}"
        );
        let content = Some(("application/json", good.as_str()));
        let mut other = infra.browser();
        let sign_in = other.send_body("POST", SESSIONS, origins, content);
        let sign_in = sign_in.await?;
        assert_eq!(
            refusal(&sign_in),
            refused(403, "wrong_origin"),
            "{origins:?}"
        );
        assert_eq!(sign_in.headers("set-cookie"), [""; 0], "{origins:?}");
    }
    // The origin is checked first, so another site learns nothing about addresses, methods or sessions.
    for (method, path, from_infra) in [
        ("POST", "/api/v1/unknown", (404, "not_found")),
        ("PUT", CURRENT, (405, "method_not_allowed")),
        ("PATCH", SESSIONS, (405, "method_not_allowed")),
    ] {
        let from_other = browser.send(method, path, &[evil]).await?;
        assert_eq!(
            refusal(&from_other),
            refused(403, "wrong_origin"),
            "{method} {path}"
        );
        let from_own = browser.send(method, path, &[own]).await?;
        let from_infra = refused(from_infra.0, from_infra.1);
        assert_eq!(refusal(&from_own), from_infra, "{method} {path}");
    }
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 1);
    assert_eq!(infra.database.number(FAILURES).await?, 0);

    let read = browser.send("GET", CURRENT, &[evil]).await?;
    assert_eq!(read.status, 200, "a GET needs no Origin: {read:?}");
    let sign_out = browser.send("DELETE", CURRENT, &[own]).await?;
    assert_eq!(sign_out.status, 204, "{sign_out:?}");

    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_each_operation_is_closed_as_the_contract_says() -> TestResult {
    let infra = Infra::start("contract").await?;
    let own = infra.url.clone();
    let mut browser = infra.browser();
    // The known operations first, so that this test does not depend on the reader of the contract alone.
    assert_eq!(browser.get(METHODS).await?.status, 200);
    for method in ["GET", "DELETE"] {
        let closed = browser.send(method, CURRENT, &[&own]).await?;
        assert_eq!(refusal(&closed), refused(401, "signed_out"), "{method}");
    }

    let operations = contract::read(&contract::file()?)?;
    let methods = ["GET", "PUT", "POST", "PATCH", "DELETE"];
    for operation in &operations {
        // `path` is the template of the contract. The request goes to an address with a value for each parameter.
        let (method, path) = (operation.method.as_str(), operation.path.as_str());
        let address = address_of(path);
        let without_session = browser.send(method, &address, &[&own]).await?;
        let (status, code) = refusal(&without_session);
        if operation.access.permission == "public" {
            let is_open = ![401, 403, 404, 405].contains(&status);
            assert!(is_open, "{method} {path} is public: {status} {code}");
        } else {
            assert_eq!(
                (status, code.as_str()),
                (401, "signed_out"),
                "{method} {path}"
            );
            assert!(operation.declares(401, "signed_out"), "{method} {path}");
        }
        if method != "GET" {
            let other_site = browser.send(method, &address, &["https://evil.example"]);
            assert_eq!(refusal(&other_site.await?), refused(403, "wrong_origin"));
            assert!(operation.declares(403, "wrong_origin"), "{method} {path}");
        }
        // A method that the contract does not have for this address is no operation.
        let is_declared = |other: &&str| {
            operations
                .iter()
                .any(|one| one.path == path && one.method == *other)
        };
        for other in methods.iter().filter(|other| !is_declared(other)) {
            let answer = browser.send(other, &address, &[&own]).await?;
            let expected = refused(405, "method_not_allowed");
            assert_eq!(refusal(&answer), expected, "{other} {path}");
        }
    }

    // An address without a row is closed for everybody, also for the administrator.
    let password = infra.set_password()?;
    let mut administrator = signed_in_browser(&infra, &password).await?;
    let unknown = [
        "/api",
        "/api/",
        "/api/v1",
        "/api/nothing",
        "/api/v1/machines/one/more",
        "/api/v2/sessions/current",
        "/api/v1/sessions/current/more",
    ];
    for path in unknown {
        for browser in [&mut browser, &mut administrator] {
            let answer = browser.get(path).await?;
            assert_eq!(refusal(&answer), refused(404, "not_found"), "{path}");
            assert_eq!(answer.header("cache-control"), Some("no-store"), "{path}");
        }
    }

    let secrets = secrets(&[&password], &[&administrator]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
