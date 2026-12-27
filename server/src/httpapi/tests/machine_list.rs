//! The list of the Machines without a database: an answer in time, and no answer without a session.

use super::*;

const MACHINES: &str = "/api/v1/machines";

/// The page asks each few seconds, and it waits 5 s for each answer.
#[tokio::test(start_paused = true)]
async fn the_list_of_machines_ends_in_time_when_the_database_is_away_or_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        let request = api_request(Method::GET, MACHINES, &[], COOKIE_OF_A_SESSION);
        let start = tokio::time::Instant::now();
        assert_not_ready(read_answer("machines-away", port, request).await);
        assert!(start.elapsed() < Duration::from_millis(2400));
        // After the check of the session, only the question for the list is left.
        let request = api_request(Method::GET, MACHINES, &[], None);
        let start = tokio::time::Instant::now();
        let answer = api_for_administrator(port).oneshot(request).await.unwrap();
        assert_not_ready(read(answer).await);
        assert!(start.elapsed() < Duration::from_millis(2400));
    }
}

/// The planted route of `access_check.rs` shows the rule, and this shows that the real list follows it.
#[tokio::test]
async fn the_list_of_machines_does_not_run_without_its_scope() {
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let routes = machines::api_routes("infra.example:8443".to_owned()).with_state(pool);
    let request = Request::get("/machines").body(Body::empty()).unwrap();
    let (status, _) = read(routes.oneshot(request).await.unwrap()).await;
    // With a scope, it is 503, because no database is there.
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn the_list_of_machines_is_closed_without_a_session() {
    let request = api_request(Method::GET, MACHINES, &[], None);
    let answer = send("machines-closed", 1, request).await;
    assert_eq!(refusal(answer).await, refused(401, "signed_out"));
}
