use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;

use sqlx::error::{DatabaseError, ErrorKind};

use super::*;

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

#[tokio::test]
async fn a_failure_of_the_database_keeps_no_text_of_it() {
    for (failure, expected) in [
        (
            sqlx::Error::Database(Box::new(Refusal("23505"))),
            "the database failed: SQLSTATE 23505",
        ),
        (
            sqlx::Error::Database(Box::new(Refusal(UNDEFINED_TABLE))),
            "the database has no tables of Infra yet, start the Server first",
        ),
        (
            sqlx::Error::Protocol("a-private-value".into()),
            "the database failed: the connection failed",
        ),
    ] {
        let failed = in_time(async { Err::<(), _>(failure) }).await;
        assert_eq!(failed.unwrap_err().to_string(), expected);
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
