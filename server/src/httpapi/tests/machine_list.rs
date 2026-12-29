//! The operations about Machines without a database: an answer in time, and no answer without a session or a scope.

use axum::Extension;

use super::*;

const MACHINES: &str = "/api/v1/machines";
const INVENTORY: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/inventory";
const MACHINE: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001";
const IDENTITY: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/identity";
const REPLACEMENT: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/replacement";
const YES: &str = r#"{"machine_id": "019b5000-0000-7000-8000-000000000002"}"#;

const OPERATIONS_ABOUT_MACHINES: [(Method, &str); 6] = [
    (Method::GET, MACHINES),
    (Method::GET, INVENTORY),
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
        .merge(inventory::api_routes())
        .merge(actions::api_routes())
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
