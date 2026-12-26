//! A change and its entry are saved together. When one of them fails, the other one is not saved.

use std::time::{Duration, Instant};

use super::entries;
use crate::running_infra::{Database, Infra, command};
use crate::{CURRENT, SESSION_ROWS, TestResult, refusal, refused, secrets, signed_in_browser};

pub const REFUSAL: &str = "CREATE FUNCTION history.planted_refusal() RETURNS trigger
    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted by a test'; END $$";
/// PostgreSQL writes no row and reports no error.
pub const LOSS: &str = "CREATE FUNCTION history.planted_loss() RETURNS trigger
    LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$";
/// A sign-in that failed after its count leaves the count, which is not the subject of this test.
const NO_ATTEMPTS: &str =
    "UPDATE access.local_accounts SET failed_attempts = 0, blocked_until = NULL";
const ACCOUNT: &str = "SELECT one::text FROM access.local_accounts AS one";

/// A failure that the test plants in the database, and the statement that removes it.
pub struct Planted {
    pub name: &'static str,
    pub plant: &'static str,
    pub remove: &'static str,
}

pub const ENTRY_FAILS: Planted = Planted {
    name: "the entry fails",
    plant: "CREATE TRIGGER planted BEFORE INSERT ON history.entries
        FOR EACH ROW EXECUTE FUNCTION history.planted_refusal()",
    remove: "DROP TRIGGER planted ON history.entries",
};
pub const ENTRY_IS_LOST: Planted = Planted {
    name: "the entry is not written, and PostgreSQL gives no error",
    plant: "CREATE TRIGGER planted BEFORE INSERT ON history.entries
        FOR EACH ROW EXECUTE FUNCTION history.planted_loss()",
    remove: "DROP TRIGGER planted ON history.entries",
};
/// Fails at the commit, which is after the entry and after the change.
pub const COMMIT_FAILS: Planted = Planted {
    name: "the commit fails after the entry",
    plant: "CREATE CONSTRAINT TRIGGER planted AFTER INSERT ON history.entries
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION history.planted_refusal()",
    remove: "DROP TRIGGER planted ON history.entries",
};

#[tokio::test]
async fn container_a_change_and_its_entry_are_saved_together() -> TestResult {
    let infra = Infra::start("saved_together").await?;
    let (own, pool) = (infra.url.clone(), &infra.database.pool);
    let old = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &old).await?;
    for function in [REFUSAL, LOSS] {
        sqlx::raw_sql(function).execute(pool).await?;
    }
    let before = entries(&infra).await?;
    assert_eq!(before.len(), 3, "{before:?}");
    let account = infra.database.text(ACCOUNT).await?;

    for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
        let name = planted.name;
        sqlx::raw_sql(planted.plant).execute(pool).await?;

        // A sign-in: no session and no cookie.
        let start = Instant::now();
        let answer = infra.browser().sign_in(&old).await?;
        assert_eq!(refusal(&answer), refused(503, "not_ready"), "{name}");
        // The page waits 5 s before it says that Infra gave no answer.
        assert!(start.elapsed() < Duration::from_secs(5), "{name}");
        // NOTE: no message shows the header, because its value would be the secret of a session.
        assert!(answer.headers("set-cookie").is_empty(), "a cookie: {name}");
        assert_eq!(infra.database.number(SESSION_ROWS).await?, 1, "{name}");

        // A sign-out: the session and its cookie stay.
        let out = browser.send("DELETE", CURRENT, &[&own]).await?;
        assert_eq!(refusal(&out), refused(503, "not_ready"), "{name}");
        let current = browser.get(CURRENT).await?;
        assert_eq!(current.status, 200, "{name}: {current:?}");

        // A new password: the command shows none, and the old password and the session stay.
        infra.database.change(NO_ATTEMPTS).await?;
        let output = command(&infra.database.url, &["set-password"])?;
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{name}: {said}");
        assert!(output.stdout.is_empty(), "{name}: the command showed text");
        assert!(!said.contains("panicked"), "{name}: {said}");
        // NOTE: no message shows the row, because CodeQL refuses a hash in the output of a test too.
        let is_same = infra.database.text(ACCOUNT).await? == account;
        assert!(is_same, "{name}: the account changed");
        assert_eq!(infra.database.number(SESSION_ROWS).await?, 1, "{name}");

        assert_eq!(entries(&infra).await?, before, "{name}");
        sqlx::raw_sql(planted.remove).execute(pool).await?;
    }

    // Without a planted failure each change passes, so each failure above had that cause.
    let other = signed_in_browser(&infra, &old).await?;
    let out = browser.send("DELETE", CURRENT, &[&own]).await?;
    assert_eq!(out.status, 204, "{out:?}");
    let new = infra.set_password()?;
    assert_eq!(entries(&infra).await?.len(), before.len() + 3);
    let secrets = secrets(&[&old, &new], &[&browser, &other]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// A Server from before the History made this database, so it has the account and no place for an entry.
#[tokio::test]
async fn container_the_command_refuses_a_database_of_an_older_version() -> TestResult {
    let database = Database::create("older_version").await?;
    sqlx::migrate!().run(&database.pool).await?;
    let first = command(&database.url, &["set-password"])?;
    assert_eq!(first.status.code(), Some(0), "the first password");
    let account = database.text(ACCOUNT).await?;
    sqlx::raw_sql("DROP SCHEMA history CASCADE")
        .execute(&database.pool)
        .await?;

    let output = command(&database.url, &["set-password"])?;
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(output.stdout.is_empty(), "the command showed text");
    assert_eq!(said.trim_end().lines().count(), 1, "one sentence: {said}");
    let names_the_repair = said.to_lowercase().contains("start the server first");
    assert!(names_the_repair, "{said}");
    let is_same = database.text(ACCOUNT).await? == account;
    assert!(is_same, "the command changed the password without an entry");
    database.remove().await
}
