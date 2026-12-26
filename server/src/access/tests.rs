//! Tests of the access module without a database.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;

use axum::body::to_bytes;
use sqlx::error::{DatabaseError, ErrorKind};

use super::*;
use crate::machines;

/// What PostgreSQL says when it refuses a statement, with data in the text.
#[derive(Debug)]
struct Refusal(&'static str);

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl StdError for Refusal {}

impl DatabaseError for Refusal {
    fn message(&self) -> &str {
        "Key (token_hash)=(a-private-value) already exists."
    }

    fn code(&self) -> Option<Cow<'_, str>> {
        Some(self.0.into())
    }

    fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
        self
    }

    fn kind(&self) -> ErrorKind {
        ErrorKind::Other
    }
}

/// The History and the Machines make their own errors of the same failure, and a log shows those texts too.
#[tokio::test]
async fn a_failure_of_the_database_keeps_no_text_of_it() {
    let refusal = |state| sqlx::Error::Database(Box::new(Refusal(state)));
    let failures: [(&dyn Fn() -> sqlx::Error, &str, &str, &str); 3] = [
        (
            &|| refusal("23505"),
            "the database failed: SQLSTATE 23505",
            "the database failed for the History: SQLSTATE 23505",
            "the database failed: SQLSTATE 23505",
        ),
        (
            &|| refusal(UNDEFINED_TABLE),
            "the database has no tables of Infra yet, start the Server first",
            "the database has no History yet, start the Server first",
            "the database failed: SQLSTATE 42P01",
        ),
        (
            &|| sqlx::Error::Protocol("a-private-value".into()),
            "the database failed: the connection failed",
            "the database failed for the History: the connection failed",
            "the database failed: the connection failed",
        ),
    ];
    for (failure, expected, of_the_history, of_the_machines) in failures {
        let failed = in_time(async { Err::<(), _>(failure()) }).await;
        assert_eq!(failed.unwrap_err().to_string(), expected);
        let failed = history::Error::from(failure());
        assert_eq!(failed.to_string(), of_the_history);
        let failed = machines::Error::from(failure());
        assert_eq!(failed.to_string(), of_the_machines);
    }
}

#[test]
fn a_block_says_how_long_to_wait() {
    let answer = Error::TooManyAttempts { seconds: 64 }.into_response();
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.headers()[RETRY_AFTER], "64");
    let refused = Error::SignInRefused.into_response();
    assert!(!refused.headers().contains_key(RETRY_AFTER));
}

#[tokio::test]
async fn each_error_has_its_status_and_code() {
    for (error, status, code) in [
        (Error::InvalidRequest, 400, "invalid_request"),
        (Error::SignedOut, 401, "signed_out"),
        (Error::SignInRefused, 401, "sign_in_refused"),
        (Error::NoPassword, 401, "sign_in_refused"),
        (
            Error::TooManyAttempts { seconds: 1 },
            429,
            "too_many_attempts",
        ),
        (Error::NoTables, 503, "not_ready"),
        (Error::Database("a cause".to_owned()), 503, "not_ready"),
        (Error::Random, 503, "not_ready"),
        (Error::Hashing, 503, "not_ready"),
        (Error::History(history::Error::NotWritten), 503, "not_ready"),
    ] {
        let name = error.to_string();
        let answer = error.into_response();
        assert_eq!(answer.status().as_u16(), status, "{name}");
        let body = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["code"], code, "{name}");
    }
}
