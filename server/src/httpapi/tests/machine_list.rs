//! The operations about Machines without a database: an answer in time, and no answer without a session or a scope.

use axum::Extension;

use super::*;

const MACHINES: &str = "/api/v1/machines";
const INVENTORY: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/inventory";
const MACHINE: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001";
const IDENTITY: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/identity";
const REPLACEMENT: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/replacement";
const YES: &str = r#"{"machine_id": "019b5000-0000-7000-8000-000000000002"}"#;

const FINDINGS: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/findings";
const FINDINGS_PAGE: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/findings/page?source_package=linux&group=high&cursor=4.CVE-2024-1";
const UPDATES: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/updates";
const UPDATE_PAGE: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/updates/findings?name=linux&architecture=amd64";

const BY_VULNERABILITY: &str = "/api/v1/findings/by-vulnerability?state=needs_attention&severity=high&is_exploited=true&system=ubuntu-24.04&search=libssl&group=exploited&source_package=linux&page=2";
const SUMMARY: &str = "/api/v1/findings/summary";
const BY_MACHINE: &str = "/api/v1/findings/by-machine?system=rocky-9&page=2";
const VULNERABILITY: &str = "/api/v1/vulnerabilities/CVE-2024-53104";
const AFFECTED: &str = "/api/v1/vulnerabilities/CVE-2024-53104/machines";
const CHANGES: &str =
    "/api/v1/vulnerabilities/CVE-2024-53104/changes?cursor=019b5000-0000-7000-8000-000000000001";

const OPERATIONS_ABOUT_MACHINES: [(Method, &str); 16] = [
    (Method::GET, MACHINES),
    (Method::GET, INVENTORY),
    (Method::GET, FINDINGS),
    (Method::GET, FINDINGS_PAGE),
    (Method::GET, UPDATES),
    (Method::GET, UPDATE_PAGE),
    (Method::GET, SUMMARY),
    (Method::GET, BY_VULNERABILITY),
    (Method::GET, BY_MACHINE),
    (Method::GET, VULNERABILITY),
    (Method::GET, AFFECTED),
    (Method::GET, CHANGES),
    (Method::DELETE, MACHINE),
    (Method::DELETE, IDENTITY),
    (Method::POST, REPLACEMENT),
    (Method::DELETE, REPLACEMENT),
];

/// The request of the page, which has a body only for Yes.
fn request_of(method: &Method, path: &str, origins: &[&str], cookie: Option<&str>) -> Request {
    let mut request = api_request(method.clone(), path, origins, cookie);
    if method == Method::POST {
        let content_type = HeaderValue::from_static("application/json");
        request.headers_mut().insert(CONTENT_TYPE, content_type);
        *request.body_mut() = Body::from(YES);
    }
    request
}

/// The pages ask each few seconds, and they wait 5 s for each answer.
#[tokio::test(start_paused = true)]
async fn each_operation_about_machines_ends_in_time_when_the_database_is_away_or_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        for (method, path) in OPERATIONS_ABOUT_MACHINES {
            let request = request_of(&method, path, &[INFRA], COOKIE_OF_A_SESSION);
            let start = tokio::time::Instant::now();
            assert_not_ready(read_answer("machines-away", port, request).await);
            assert!(
                start.elapsed() < Duration::from_millis(2400),
                "{method} {path}"
            );
            // After the check of the session, only the question of the operation is left.
            let request = request_of(&method, path, &[INFRA], None);
            let start = tokio::time::Instant::now();
            let answer = api_for_administrator(port).oneshot(request).await.unwrap();
            assert_not_ready(read(answer).await);
            assert!(
                start.elapsed() < Duration::from_millis(2400),
                "{method} {path}"
            );
        }
    }
}

/// The planted route of `access_check.rs` shows the rule, and this shows that the real operations follow it.
#[tokio::test]
async fn no_operation_about_machines_runs_without_its_scope() {
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let routes = machines::api_routes("infra.example:8443".to_owned());
    let routes = routes
        .merge(list_of_machines::api_routes())
        .merge(inventory::api_routes())
        .merge(findings::api_routes())
        .merge(actions::api_routes(jobs(&pool)))
        .layer(Extension(Person::LocalAccount))
        .with_state(pool);
    for (method, path) in OPERATIONS_ABOUT_MACHINES {
        let path = path.trim_start_matches("/api/v1");
        let request = request_of(&method, path, &[], None);
        let (status, _) = read(routes.clone().oneshot(request).await.unwrap()).await;
        // With a scope, it is 503, because no database is there.
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{method} {path}");
    }
}

#[tokio::test]
async fn the_operations_about_machines_are_closed_without_a_session() {
    for (method, path) in OPERATIONS_ABOUT_MACHINES {
        let request = request_of(&method, path, &[INFRA], None);
        let answer = send("machines-closed", 1, request).await;
        let expected = refused(401, "signed_out");
        assert_eq!(refusal(answer).await, expected, "{method} {path}");
    }
}

/// The database is away, so the answer comes without a question to it.
#[tokio::test]
async fn an_address_without_an_id_is_no_machine_to_change() {
    for id in ["no-id", "1", "%00", "%FF"] {
        for (method, path) in [
            (Method::DELETE, format!("{MACHINES}/{id}")),
            (Method::DELETE, format!("{MACHINES}/{id}/identity")),
            (Method::DELETE, format!("{MACHINES}/{id}/replacement")),
            (Method::POST, format!("{MACHINES}/{id}/replacement")),
        ] {
            let request = request_of(&method, &path, &[INFRA], None);
            let answer = api_for_administrator(1).oneshot(request).await.unwrap();
            assert_eq!(refusal(answer).await, refused(404, "not_found"), "{path}");
        }
    }
}

/// The query comes before the database: with the database away, another order would answer `not_ready`.
#[tokio::test(start_paused = true)]
async fn a_page_of_findings_that_infra_cannot_read_is_refused_before_the_database() {
    let api = api_for_administrator(1);
    let unreadable = refused(400, "invalid_request");
    let away = refused(503, "not_ready");
    for (query, expected) in [
        ("findings/page?source_package=linux&group=high", &away),
        ("findings/page?source_package=linux&group=High", &unreadable),
        ("findings/page?source_package=linux", &unreadable),
        ("findings/page?group=high", &unreadable),
        ("findings/page", &unreadable),
        (
            "findings/page?source_package=linux&group=high&cursor=",
            &unreadable,
        ),
        (
            "findings/page?source_package=linux&group=high&cursor=9.CVE-1",
            &unreadable,
        ),
        (
            "findings/page?source_package=linux&group=high&page=2",
            &unreadable,
        ),
        (
            "updates/findings?name=linux&architecture=amd64&cursor=5.CVE-1",
            &away,
        ),
        ("updates/findings?name=linux", &unreadable),
        (
            "updates/findings?name=linux&architecture=amd64&cursor=CVE-1",
            &unreadable,
        ),
        (
            "updates/findings?name=linux&architecture=amd64&name=a",
            &unreadable,
        ),
    ] {
        let path = format!("{MACHINE}/{query}");
        let request = api_request(Method::GET, &path, &[], None);
        let answer = api.clone().oneshot(request).await.unwrap();
        assert_eq!(refusal(answer).await, *expected, "{query}");
    }
}

/// Without a question to the database, which is away.
#[tokio::test(start_paused = true)]
async fn a_filter_of_the_findings_that_infra_cannot_read_is_refused_before_the_database() {
    let api = api_for_administrator(1);
    for query in [
        "by-vulnerability?severity=red",
        "by-vulnerability?source_package=linux",
        "by-vulnerability?tag=web",
        "by-machine?group=high",
        "by-machine?page=0",
        "summary?state=needs_attention",
    ] {
        let path = format!("/api/v1/findings/{query}");
        let request = api_request(Method::GET, &path, &[], None);
        let answer = api.clone().oneshot(request).await.unwrap();
        assert_eq!(
            refusal(answer).await,
            refused(400, "invalid_request"),
            "{query}"
        );
    }
    for id in ["CVE%201", "%00", "%FF", "%2F"] {
        let path = format!("/api/v1/vulnerabilities/{id}");
        let request = api_request(Method::GET, &path, &[], None);
        let answer = api.clone().oneshot(request).await.unwrap();
        assert_eq!(refusal(answer).await, refused(404, "not_found"), "{id}");
    }
    for query in ["cursor=1", "cursor=", "page=2"] {
        let path = format!("{VULNERABILITY}/changes?{query}");
        let request = api_request(Method::GET, &path, &[], None);
        let answer = api.clone().oneshot(request).await.unwrap();
        let expected = refused(400, "invalid_request");
        assert_eq!(refusal(answer).await, expected, "{query}");
    }
}
