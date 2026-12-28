//! The list of the Machines and the Inventory of one without a database: an answer in time, and no answer without a session.

use super::*;

const MACHINES: &str = "/api/v1/machines";
const INVENTORY: &str = "/api/v1/machines/019b5000-0000-7000-8000-000000000001/inventory";

/// The pages ask each few seconds, and they wait 5 s for each answer.
#[tokio::test(start_paused = true)]
async fn a_question_about_machines_ends_in_time_when_the_database_is_away_or_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        for path in [MACHINES, INVENTORY] {
            let request = api_request(Method::GET, path, &[], COOKIE_OF_A_SESSION);
            let start = tokio::time::Instant::now();
            assert_not_ready(read_answer("machines-away", port, request).await);
            assert!(start.elapsed() < Duration::from_millis(2400), "{path}");
            // After the check of the session, only the question of the operation is left.
            let request = api_request(Method::GET, path, &[], None);
            let start = tokio::time::Instant::now();
            let answer = api_for_administrator(port).oneshot(request).await.unwrap();
            assert_not_ready(read(answer).await);
            assert!(start.elapsed() < Duration::from_millis(2400), "{path}");
        }
    }
}

/// The planted route of `access_check.rs` shows the rule, and this shows that the real operations follow it.
#[tokio::test]
async fn no_operation_about_machines_runs_without_its_scope() {
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let routes = machines::api_routes("infra.example:8443".to_owned());
    let routes = routes.merge(inventory::api_routes()).with_state(pool);
    for path in [MACHINES, INVENTORY] {
        let path = path.trim_start_matches("/api/v1");
        let request = Request::get(path).body(Body::empty()).unwrap();
        let (status, _) = read(routes.clone().oneshot(request).await.unwrap()).await;
        // With a scope, it is 503, because no database is there.
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
    }
}

#[tokio::test]
async fn the_operations_about_machines_are_closed_without_a_session() {
    for path in [MACHINES, INVENTORY] {
        let request = api_request(Method::GET, path, &[], None);
        let answer = send("machines-closed", 1, request).await;
        assert_eq!(refusal(answer).await, refused(401, "signed_out"), "{path}");
    }
}
