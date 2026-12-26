//! No secret of a request is in the log or in the answer, also when Infra cannot read the request.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use tracing_subscriber::filter::LevelFilter;
use uuid::Uuid;

use super::*;

/// The log of this test in memory.
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    /// Writes each line of this thread here until the guard goes away. A test runs all its requests in one thread.
    /// NOTE: only with nextest, one process for each test. A thread of another test can switch a line off for all.
    pub fn follow(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(LevelFilter::TRACE)
            // Without colours, a test can look for `name="value"`.
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Log {
    fn write(&mut self, text: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(text)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The secrets are made here, because CodeQL refuses a password in the code of a test too.
#[tokio::test(start_paused = true)]
async fn no_log_and_no_answer_has_a_secret_of_a_request() {
    let log = Log::default();
    let _guard = log.follow();

    let secret = || Uuid::now_v7().simple().to_string();
    let (password, text, field, cookie) = (secret(), secret(), secret(), secret());
    let number = Uuid::now_v7().as_u64_pair().1.to_string();
    // Also with the sign-in, because a browser with a session sends it there too.
    let header = format!("__Host-infra-session={cookie}");
    let mut answers = String::new();
    for (body, status) in [
        (json!({ "password": password }).to_string(), 503),
        // A JSON error repeats a value at each of these three places.
        (json!(text).to_string(), 400),
        (json!({ field.as_str(): "" }).to_string(), 400),
        (format!(r#"{{"password":{number}}}"#), 400),
    ] {
        let mut request = sign_in_with(JSON, body);
        let value = HeaderValue::from_str(&header).unwrap();
        request.headers_mut().insert(COOKIE, value);
        let answer = read_answer("log", 1, request).await;
        assert_eq!(answer.0.as_u16(), status);
        answers += &answer.1;
    }
    for method in [Method::GET, Method::DELETE] {
        let request = api_request(method, CURRENT, &[INFRA], Some(&header));
        let answer = read_answer("log", 1, request).await;
        answers += &answer.1;
        assert_not_ready(answer);
    }
    // Somebody can send a proof in place of an end date, or beside it.
    let proof = secret();
    let api = api_for_administrator(1);
    for (body, status) in [
        (json!({ "expires_at": joining::end_date() }), 503),
        (json!({ "expires_at": proof }), 400),
        (json!({ "token": proof }), 400),
        (json!({ proof.as_str(): "" }), 400),
        (json!(proof), 400),
    ] {
        let request = joining::create_request(body.to_string());
        let answer = read(api.clone().oneshot(request).await.unwrap()).await;
        assert_eq!(answer.0.as_u16(), status);
        answers += &answer.1;
    }
    // A refused change goes through the code that writes its entry, which fails here.
    let foreign = ["https://evil.example"];
    let request = api_request(Method::DELETE, CURRENT, &foreign, Some(&header));
    let answer = read_answer("log", 1, request).await;
    assert_eq!(answer.0, StatusCode::FORBIDDEN);
    answers += &answer.1;

    let log = log.text();
    let unsaved = log.matches("a refusal has no History entry").count();
    assert_eq!(unsaved, 1, "the log is not complete");
    let failures = log.matches("a request to the API failed").count();
    assert_eq!(failures, 4, "the log is not complete");
    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    let secrets = [password, text, field, number, cookie, proof];
    for (position, secret) in secrets.iter().enumerate() {
        assert!(!log.contains(secret), "the log has secret {position}");
        assert!(!answers.contains(secret), "an answer has it: {position}");
    }
}
