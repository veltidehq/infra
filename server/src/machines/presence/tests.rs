//! Tests of the presence without a database.

use tokio::time::timeout;

use super::super::join::tests::log_of;
use super::*;

/// The Server also asks its database for other things, so one line is enough for the whole failure.
#[tokio::test(start_paused = true)]
async fn a_database_that_is_away_gives_one_line_in_the_log() {
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let log = log_of(async {
        let kept = timeout(RECORD_INTERVAL * 10, keep(&pool)).await;
        assert!(kept.is_err(), "it ended");
    })
    .await;
    let lines = log.matches("the Server cannot record its presence");
    assert_eq!(lines.count(), 1, "{log}");
}
