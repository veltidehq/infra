//! The proofs to join without a database: a request that Infra cannot read, and an answer in time.

use super::*;

const PROOFS: &str = "/api/v1/join-proofs";

/// What the form sends. The session is planted, so the request needs no cookie.
pub fn create_request(body: String) -> Request {
    let mut request = api_request(Method::POST, PROOFS, &[INFRA], None);
    let json = HeaderValue::from_static("application/json");
    request.headers_mut().insert(CONTENT_TYPE, json);
    *request.body_mut() = Body::from(body);
    request
}

fn withdraw_request(id: &str) -> Request {
    let path = format!("{PROOFS}/{id}");
    api_request(Method::DELETE, &path, &[INFRA], None)
}

/// An end date in 7 days, as RFC 3339 in UTC. The clock is the real one, also when the test stops the other clock.
pub fn end_date() -> String {
    let in_7_days = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(7 * 24);
    in_7_days.to_string()
}

/// The input comes before the database: with the database away, another order would answer `not_ready`.
#[tokio::test(start_paused = true)]
async fn a_new_proof_that_infra_cannot_read_is_refused_before_the_database() {
    let api = api_for_administrator(1);
    let end = end_date();
    assert!(end.ends_with('Z'), "{end}");
    let with_offset = end.replace('Z', "+00:00");
    let without_offset = end.trim_end_matches('Z');
    let only_the_date = &end[..10];
    let field = |value: Value| json!({ "expires_at": value }).to_string();
    let unreadable = refused(400, "invalid_request");
    for (name, body, expected) in [
        ("in UTC", field(json!(end)), refused(503, "not_ready")),
        (
            "with an offset",
            field(json!(with_offset)),
            refused(503, "not_ready"),
        ),
        (
            "no offset",
            field(json!(without_offset)),
            unreadable.clone(),
        ),
        ("no time", field(json!(only_the_date)), unreadable.clone()),
        ("no date", field(json!("tomorrow")), unreadable.clone()),
        ("an empty text", field(json!("")), unreadable.clone()),
        ("a number", field(json!(1_800_000_000)), unreadable.clone()),
        ("nothing", field(Value::Null), unreadable.clone()),
        ("no field", "{}".to_owned(), unreadable.clone()),
        (
            "another field",
            json!({"expires_at": end, "name": "laptops"}).to_string(),
            unreadable.clone(),
        ),
        // The kind is not a choice: this story has only the Agent.
        (
            "a kind",
            json!({"expires_at": end, "kind": "reader"}).to_string(),
            unreadable.clone(),
        ),
        ("an array", json!([end]).to_string(), unreadable.clone()),
        ("only a text", json!(end).to_string(), unreadable.clone()),
        ("no body", String::new(), unreadable),
    ] {
        let answer = api.clone().oneshot(create_request(body)).await.unwrap();
        assert_eq!(refusal(answer).await, expected, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_id_of_a_proof_that_is_no_uuid_is_refused_before_the_database() {
    let api = api_for_administrator(1);
    let id = uuid::Uuid::now_v7();
    let unreadable = refused(400, "invalid_request");
    for (id, expected) in [
        (id.to_string(), refused(503, "not_ready")),
        ("not-an-id".to_owned(), unreadable.clone()),
        (format!("{id}0"), unreadable.clone()),
        ("1".to_owned(), unreadable),
    ] {
        let answer = api.clone().oneshot(withdraw_request(&id)).await.unwrap();
        assert_eq!(refusal(answer).await, expected, "{id}");
    }
}

/// The page waits 5 s. After that it cannot say whether a proof exists, so each answer comes before.
#[tokio::test(start_paused = true)]
async fn each_operation_with_a_proof_ends_in_time_when_the_database_goes_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = api_for_administrator(silent.local_addr().unwrap().port());
    let id = uuid::Uuid::now_v7().to_string();
    for (name, request) in [
        ("list", api_request(Method::GET, PROOFS, &[], None)),
        (
            "create",
            create_request(json!({"expires_at": end_date()}).to_string()),
        ),
        ("withdraw", withdraw_request(&id)),
    ] {
        let start = tokio::time::Instant::now();
        assert_not_ready(read(api.clone().oneshot(request).await.unwrap()).await);
        assert!(start.elapsed() < Duration::from_millis(2400), "{name}");
    }
}

/// With the session check: the database is away or silent from the first question on.
#[tokio::test(start_paused = true)]
async fn each_operation_with_a_proof_ends_in_time_when_the_database_is_away_or_silent() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = uuid::Uuid::now_v7().to_string();
    for port in [1, silent.local_addr().unwrap().port()] {
        let mut create = create_request(json!({"expires_at": end_date()}).to_string());
        let mut withdraw = withdraw_request(&id);
        let mut list = api_request(Method::GET, PROOFS, &[], None);
        for request in [&mut create, &mut withdraw, &mut list] {
            let cookie = HeaderValue::from_static("__Host-infra-session=a-secret");
            request.headers_mut().insert(COOKIE, cookie);
        }
        for request in [list, create, withdraw] {
            let start = tokio::time::Instant::now();
            assert_not_ready(read_answer("proof-away", port, request).await);
            assert!(start.elapsed() < Duration::from_millis(2400));
        }
    }
}
