//! Tests of the HTTP routes without a database.

mod access_check;
mod answers;
mod contract;
mod joining;
mod log;
mod machine_list;
mod refusals;

use super::*;
use axum::body::{Body, to_bytes};
use axum::http::header::{CONTENT_TYPE, COOKIE};
use std::time::Instant;
use tokio::net::TcpListener;
use tower::ServiceExt;

const INFRA: &str = "https://infra.example";
const CURRENT: &str = "/api/v1/sessions/current";
const SESSIONS: &str = "/api/v1/sessions";
const COOKIE_OF_A_SESSION: Option<&str> = Some("__Host-infra-session=a-secret");

/// A web folder of its own for each test, and a database at `port` of this machine.
async fn send(test: &str, port: u16, request: Request) -> Response {
    let web = std::env::temp_dir().join(format!("infra-httpapi-{}-{test}", std::process::id()));
    std::fs::create_dir_all(web.join("_app/immutable")).unwrap();
    std::fs::write(web.join("index.html"), "<h1>Infra</h1>").unwrap();
    std::fs::write(web.join("_app/start.js"), "start()").unwrap();
    std::fs::write(web.join("_app/immutable/a1b2.js"), "asset()").unwrap();

    let response = server(&web, port).oneshot(request).await.unwrap();
    std::fs::remove_dir_all(web).unwrap();
    response
}

/// The routes of one Server with its own limit of refusals, and a database at `port` of this machine.
/// Nothing here starts a check.
fn vulnerability_data(pool: &PgPool) -> VulnerabilityData {
    // Another test of this process can have installed it before, and no route here needs a request.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let settings = vulndata::Settings {
        source: "http://127.0.0.1:1/latest.json".parse().unwrap(),
        folder: "/no-such-folder".into(),
        grype: "/bin/false".into(),
    };
    VulnerabilityData::new(pool.clone(), jobs(pool), settings, "/bin/false".into()).unwrap()
}

fn jobs(pool: &PgPool) -> riverqueue::Client {
    let database = riverqueue::database::PostgresDatabase::new(pool.clone());
    riverqueue::Client::builder(database).build().unwrap()
}

fn server(web: &Path, port: u16) -> Router {
    let url = format!("postgres://infra:hidden@127.0.0.1:{port}/infra");
    let (_state, has_lock) = watch::channel(true);
    let pool = PgPool::connect_lazy(&url).unwrap();
    let origin = HeaderValue::from_static(INFRA);
    let (data, jobs) = (vulnerability_data(&pool), jobs(&pool));
    let addresses = Addresses {
        origin,
        of_agents: "infra.example:8443".to_owned(),
    };
    router(
        pool,
        has_lock,
        addresses,
        web,
        TaskTracker::new(),
        data,
        jobs,
    )
}

async fn respond(test: &str, port: u16, path: &str) -> Response {
    let request = Request::get(path).body(Body::empty()).unwrap();
    send(test, port, request).await
}

async fn read(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

async fn ask(test: &str, port: u16, path: &str) -> (StatusCode, String) {
    read(respond(test, port, path).await).await
}

/// The status and the code of an answer that has the error shape.
async fn refusal(response: Response) -> (u16, String) {
    let (status, body) = read(response).await;
    let body: Value = serde_json::from_str(&body).unwrap();
    assert!(body["error"]["message"].is_string(), "{body}");
    assert_eq!(body["error"]["details"], json!({}), "{body}");
    let code = body["error"]["code"].as_str().unwrap().to_owned();
    (status.as_u16(), code)
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

fn api_request(method: Method, path: &str, origins: &[&str], cookie: Option<&str>) -> Request {
    let mut request = Request::builder().method(method).uri(path);
    for origin in origins {
        request = request.header(ORIGIN, *origin);
    }
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, cookie);
    }
    request.body(Body::empty()).unwrap()
}

const JSON: Option<&str> = Some("application/json");

fn sign_in_request() -> Request {
    sign_in_with(JSON, r#"{"password":"a-guess"}"#.to_owned())
}

fn sign_in_with(content_type: Option<&'static str>, body: String) -> Request {
    let mut request = api_request(Method::POST, SESSIONS, &[INFRA], None);
    if let Some(content_type) = content_type {
        let content_type = HeaderValue::from_static(content_type);
        request.headers_mut().insert(CONTENT_TYPE, content_type);
    }
    *request.body_mut() = Body::from(body);
    request
}

fn assert_not_ready((status, body): (StatusCode, String)) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["error"]["code"], "not_ready");
    assert_eq!(body["error"]["message"], "The database does not answer.");
    assert_eq!(
        body["error"]["details"],
        json!({}),
        "the cause is for the log"
    );
}

#[tokio::test]
async fn healthz_answers_without_the_database() {
    let (status, _) = ask("healthz", 1, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn readyz_refuses_when_the_database_is_down() {
    assert_not_ready(ask("down", 1, "/readyz").await);
}

#[tokio::test]
async fn readyz_refuses_in_time_when_the_database_is_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let start = Instant::now();
    assert_not_ready(ask("silent", silent.local_addr().unwrap().port(), "/readyz").await);
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn root_and_client_routes_give_the_web_interface() {
    for (test, path) in [("root", "/"), ("client-route", "/machines/x")] {
        let (status, body) = ask(test, 1, path).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "<h1>Infra</h1>"));
    }
}

#[tokio::test]
async fn the_browser_checks_the_page_each_time() {
    for (test, path) in [("cache-root", "/"), ("cache-route", "/machines/x")] {
        assert_eq!(
            respond(test, 1, path).await.headers()[CACHE_CONTROL],
            "no-cache"
        );
    }
}

#[tokio::test]
async fn a_missing_asset_is_not_the_web_interface() {
    let (status, body) = ask("asset", 1, "/_app/start.js").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "start()"));
    let (status, body) = ask("old-asset", 1, "/_app/old.js").await;
    assert_eq!((status, body.as_str()), (StatusCode::NOT_FOUND, ""));
}

#[tokio::test]
async fn only_an_asset_that_exists_stays_in_the_cache() {
    let one_year = "public, max-age=31536000, immutable";
    for (path, status, expected) in [
        ("/_app/immutable/a1b2.js", 200, Some(one_year)),
        ("/_app/immutable/old.js", 404, Some("no-store")),
        ("/_app/immutable/", 404, Some("no-store")),
        ("/_app/start.js", 200, None),
    ] {
        let answer = respond("immutable", 1, path).await;
        let cache = answer.headers().get(CACHE_CONTROL);
        let cache = cache.map(|value| value.to_str().unwrap());
        assert_eq!(
            (answer.status().as_u16(), cache),
            (status, expected),
            "{path}"
        );
    }
}

#[tokio::test]
async fn an_asset_that_did_not_change_stays_in_the_cache() {
    let again = Request::get("/_app/immutable/a1b2.js")
        .header(
            http::header::IF_MODIFIED_SINCE,
            "Fri, 01 Jan 2100 00:00:00 GMT",
        )
        .body(Body::empty())
        .unwrap();
    let answer = send("not-modified", 1, again).await;
    assert_eq!(answer.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        answer.headers()[CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
}

#[tokio::test]
async fn each_answer_has_the_protection_headers() {
    let paths = [
        "/",
        "/machines/x",
        "/_app/start.js",
        "/_app/immutable/a1b2.js",
        "/_app/immutable/old.js",
        "/healthz",
        "/readyz",
        CURRENT,
        "/api",
    ];
    for path in paths {
        let answer = respond("headers", 1, path).await;
        for (name, value) in [
            ("content-security-policy", "frame-ancestors 'none'"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "same-origin"),
        ] {
            assert_eq!(answer.headers()[name], value, "{path}");
        }
    }
}

/// The clock jumps over the time that the entry of each refusal waits for the database, which is away.
#[tokio::test(start_paused = true)]
async fn only_the_own_origin_can_change_something() {
    let wrong: [&[&str]; 9] = [
        &[],
        &["null"],
        &["https://evil.example"],
        &["http://infra.example"],
        &["https://infra.example.evil.example"],
        &["https://infra.example:8443"],
        &[INFRA, "https://evil.example"],
        &["https://evil.example", INFRA],
        &[INFRA, INFRA],
    ];
    let changes = [
        Method::POST,
        Method::PUT,
        Method::PATCH,
        Method::DELETE,
        Method::OPTIONS,
        Method::TRACE,
        Method::CONNECT,
        // Each method that is not a read needs the own origin, also one that nobody uses.
        Method::from_bytes(b"PURGE").unwrap(),
    ];
    for origins in wrong {
        for method in &changes {
            // The sign-in has no body here: with the input first, it would answer `invalid_request`.
            for path in [CURRENT, SESSIONS, "/api/v1/unknown", "/api"] {
                let request = api_request(method.clone(), path, origins, COOKIE_OF_A_SESSION);
                let answer = send("origin", 1, request).await;
                let name = format!("{method} {path} {origins:?}");
                assert_eq!(answer.headers()[CACHE_CONTROL], "no-store", "{name}");
                let expected = refused(403, "wrong_origin");
                assert_eq!(refusal(answer).await, expected, "{name}");
            }
        }
    }
    let own = api_request(Method::DELETE, CURRENT, &[INFRA], None);
    let answer = refusal(send("own-origin", 1, own).await).await;
    assert_eq!(answer, refused(401, "signed_out"));
    for method in [Method::GET, Method::HEAD] {
        let read = api_request(method, CURRENT, &["https://evil.example"], None);
        let answer = send("read-origin", 1, read).await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn an_unknown_address_or_method_needs_no_session() {
    for path in [
        "/api",
        "/api/",
        "/api/v1",
        "/api/v1/",
        "/api/v1/unknown",
        "/api/v2/sessions/current",
    ] {
        for cookie in [None, COOKIE_OF_A_SESSION] {
            let answer = send("unknown", 1, api_request(Method::GET, path, &[], cookie)).await;
            assert_eq!(answer.headers()[CACHE_CONTROL], "no-store");
            assert_eq!(refusal(answer).await, refused(404, "not_found"), "{path}");
        }
    }
    for (method, path) in [(Method::PUT, CURRENT), (Method::GET, "/api/v1/sessions")] {
        let answer = send("method", 1, api_request(method, path, &[INFRA], None)).await;
        assert_eq!(answer.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(refusal(answer).await, refused(405, "method_not_allowed"));
    }
}

/// The input comes before the database: with the database away, another order would answer `not_ready`.
#[tokio::test]
async fn a_body_that_infra_cannot_read_is_refused_before_the_database() {
    let good = r#"{"password":"a-guess"}"#;
    let form = "application/x-www-form-urlencoded";
    for (content_type, body) in [
        (JSON, r#"["a-guess"]"#),
        (JSON, r#"{"password":"a-guess","name":"administrator"}"#),
        (JSON, r#"{"password":1}"#),
        (JSON, "password=a-guess"),
        (JSON, ""),
        (None, good),
        (Some("text/plain"), good),
        (Some(form), good),
        (Some(form), "password=a-guess"),
    ] {
        let request = sign_in_with(content_type, body.to_owned());
        let answer = refusal(send("input", 1, request).await).await;
        let expected = refused(400, "invalid_request");
        assert_eq!(answer, expected, "{content_type:?} {body}");
    }
}

/// Infra reads the longest body and goes on to the database, which is away.
#[tokio::test(start_paused = true)]
async fn a_body_has_at_most_16_kib() {
    let around = r#"{"password":""}"#.len();
    for (length, expected) in [
        (16 * 1024, refused(503, "not_ready")),
        (16 * 1024 + 1, refused(400, "invalid_request")),
    ] {
        let body = json!({"password": "x".repeat(length - around)}).to_string();
        assert_eq!(body.len(), length);
        let answer = send("length", 1, sign_in_with(JSON, body)).await;
        assert_eq!(refusal(answer).await, expected, "{length}");
    }
}

/// A row without a route answers `not_found` to everybody, and without this test only CI shows it.
#[tokio::test(start_paused = true)]
async fn each_row_of_the_access_list_has_a_route() {
    for row in &OPERATIONS {
        let request = api_request(row.method().clone(), row.path, &[INFRA], None);
        let status = send("rows", 1, request).await.status().as_u16();
        let has_route = ![404, 405].contains(&status);
        assert!(has_route, "{} {}: {status}", row.method(), row.path);
    }
}

/// The clock of this test jumps to the next limit when nothing else can happen.
#[tokio::test(start_paused = true)]
async fn each_operation_ends_in_time_when_the_database_is_away_or_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        let read = |path| api_request(Method::GET, path, &[], COOKIE_OF_A_SESSION);
        for request in [
            read("/api/v1/sign-in-methods"),
            read(CURRENT),
            read("/api/v1/history-entries"),
            api_request(Method::DELETE, CURRENT, &[INFRA], COOKIE_OF_A_SESSION),
            sign_in_request(),
        ] {
            let start = tokio::time::Instant::now();
            assert_not_ready(read_answer("away", port, request).await);
            // Each operation asks at most two times, and the page waits 5 s.
            assert!(start.elapsed() < Duration::from_millis(2400));
        }
    }
}

/// The entry of a refusal waits for the database, and the page waits 5 s for the refusal.
#[tokio::test(start_paused = true)]
async fn a_refusal_ends_in_time_when_the_database_is_away_or_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        for request in [
            api_request(Method::POST, SESSIONS, &["https://evil.example"], None),
            api_request(Method::DELETE, CURRENT, &[], COOKIE_OF_A_SESSION),
        ] {
            let start = tokio::time::Instant::now();
            let answer = send("refusal-away", port, request).await;
            assert_eq!(refusal(answer).await, refused(403, "wrong_origin"));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }
}

/// The session is planted, so the only question to the database at `port` is the one of the operation itself.
fn api_for_administrator(port: u16) -> Router {
    let url = format!("postgres://infra@127.0.0.1:{port}/infra");
    let pool = PgPool::connect_lazy(&url).unwrap();
    let administrator = || Session::planted(vec![access::Role::Administrator], true);
    api(
        access::api_routes()
            .merge(history::api_routes())
            .merge(machines::api_routes("infra.example:8443".to_owned()))
            .merge(list_of_machines::api_routes())
            .merge(inventory::api_routes())
            .merge(findings::api_routes())
            .merge(actions::api_routes(jobs(&pool)))
            .merge(vulndata::api_routes(vulnerability_data(&pool))),
        &OPERATIONS,
        move |_| async move { Ok(administrator()) },
        async |_| {},
        pool,
        HeaderValue::from_static(INFRA),
        TaskTracker::new(),
    )
}

#[tokio::test(start_paused = true)]
async fn an_operation_ends_in_time_when_the_database_goes_silent_after_the_session_check() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = api_for_administrator(silent.local_addr().unwrap().port());
    let description = "/api/v1/vulnerabilities/CVE-2024-53104/description";
    for (method, path) in [
        (Method::DELETE, CURRENT),
        (Method::GET, "/api/v1/history-entries"),
        (Method::GET, "/api/v1/vulnerability-data"),
        (Method::GET, description),
    ] {
        let start = tokio::time::Instant::now();
        let request = api_request(method, path, &[INFRA], None);
        assert_not_ready(read(api.clone().oneshot(request).await.unwrap()).await);
        assert!(start.elapsed() < Duration::from_millis(2400), "{path}");
    }
}

/// The query comes before the database: with the database away, another order would answer `not_ready`.
#[tokio::test(start_paused = true)]
async fn a_query_of_the_history_that_infra_cannot_read_is_refused_before_the_database() {
    let api = api_for_administrator(1);
    let id = uuid::Uuid::now_v7();
    let unreadable = refused(400, "invalid_request");
    for (query, expected) in [
        (format!("cursor={id}"), refused(503, "not_ready")),
        ("cursor=".to_owned(), unreadable.clone()),
        (format!("cursor={id}&cursor={id}"), unreadable.clone()),
        ("cursor=not-an-id".to_owned(), unreadable.clone()),
        (format!("cursor={id}0"), unreadable.clone()),
        ("limit=5".to_owned(), unreadable.clone()),
        (format!("cursor={id}&page=2"), unreadable),
    ] {
        let path = format!("/api/v1/history-entries?{query}");
        let request = api_request(Method::GET, &path, &[], None);
        let answer = api.clone().oneshot(request).await.unwrap();
        assert_eq!(refusal(answer).await, expected, "{query}");
    }
}

async fn read_answer(test: &str, port: u16, request: Request) -> (StatusCode, String) {
    read(send(test, port, request).await).await
}
