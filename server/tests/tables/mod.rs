//! What only the tables can show: one transaction for the changes that belong together, no lock, and unique rows.
//! Also what needs tables first: a late answer in the middle of a sign-in, and a command that cannot show its password.

use std::process::{Command, Output};
use std::time::{Duration, Instant};

use super::{
    CURRENT, FAILURES, SESSION_ROWS, TestResult, administrator, refusal, refused, secrets,
    signed_in_browser,
};
use crate::running_infra::{Database, Infra, PASSWORD_LENGTH, command};

/// Refuses to start or to end a session when the same transaction did not change the account before.
const ONE_TRANSACTION: &str = "
    CREATE FUNCTION access.check_transaction() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF (SELECT one.xmin FROM access.local_accounts AS one)
            IS DISTINCT FROM pg_current_xact_id()::xid
        THEN RAISE EXCEPTION 'another transaction changed the account';
        END IF;
        RETURN NULL;
    END $$;
    CREATE TRIGGER check_transaction BEFORE INSERT OR DELETE ON access.sessions
        FOR EACH STATEMENT EXECUTE FUNCTION access.check_transaction();";

/// Refuses a change of the account by a connection that has a lock like the one of the Server.
const NO_LOCK: &str = "
    CREATE FUNCTION access.check_lock() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid())
        THEN RAISE EXCEPTION 'the connection has a lock';
        END IF;
        RETURN NULL;
    END $$;
    CREATE TRIGGER check_lock BEFORE INSERT OR UPDATE ON access.local_accounts
        FOR EACH STATEMENT EXECUTE FUNCTION access.check_lock();";

/// With two transactions, the command could replace the password between them, and the old one would leave a session.
#[tokio::test]
async fn container_a_sign_in_is_one_transaction() -> TestResult {
    let infra = Infra::start("one_transaction").await?;
    let password = infra.set_password()?;
    sqlx::raw_sql(ONE_TRANSACTION)
        .execute(&infra.database.pool)
        .await?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    // The second one also ends the session that the browser sent.
    let again = browser.sign_in(&password).await?;
    assert_eq!(again.status, 201, "{again:?}");
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Without a Server, because the command cannot get a lock that a Server has.
#[tokio::test]
async fn container_the_command_is_one_transaction_and_takes_no_lock() -> TestResult {
    let database = Database::create("command_alone").await?;
    sqlx::migrate!().run(&database.pool).await?;
    for checks in [ONE_TRANSACTION, NO_LOCK] {
        sqlx::raw_sql(checks).execute(&database.pool).await?;
    }
    // The first one makes the account, and the second one changes it.
    for run in ["the first password", "a new password"] {
        let output = command(&database.url, &["set-password"])?;
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{run}: {said}");
    }
    database.remove().await
}

#[tokio::test]
async fn container_two_rows_cannot_be_one_session_or_two_accounts() -> TestResult {
    let infra = Infra::start("unique").await?;
    let password = infra.set_password()?;
    let browser = signed_in_browser(&infra, &password).await?;
    for (name, copy) in [
        (
            "the hash of a session",
            "INSERT INTO access.sessions (id, local_account_id, token_hash, expires_at)
             SELECT gen_random_uuid(), local_account_id, token_hash, expires_at FROM access.sessions",
        ),
        (
            "the account",
            "INSERT INTO access.local_accounts (id, password_salt, password_hash)
             SELECT gen_random_uuid(), password_salt, password_hash FROM access.local_accounts",
        ),
    ] {
        let copied = sqlx::query(copy).execute(&infra.database.pool).await;
        let error = copied.err().ok_or(format!("{name} is there two times"))?;
        let state = error.as_database_error().and_then(|error| error.code());
        assert_eq!(state.as_deref(), Some("23505"), "{name}");
    }
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 1);
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// The count of the attempt answers at once. The change that starts the session answers after 4 s.
const LATE_SESSION: &str = "
    CREATE FUNCTION access.answer_late() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        PERFORM pg_sleep(4);
        RETURN new;
    END $$;
    CREATE TRIGGER answer_late BEFORE UPDATE ON access.local_accounts
        FOR EACH ROW WHEN (new.failed_attempts = 0) EXECUTE FUNCTION access.answer_late();";

/// The second database call of a sign-in has the same limit as the first one.
#[tokio::test]
async fn container_a_sign_in_ends_in_time_when_the_database_answers_late_after_the_count()
-> TestResult {
    let infra = Infra::start("late_session").await?;
    let password = infra.set_password()?;
    sqlx::raw_sql(LATE_SESSION)
        .execute(&infra.database.pool)
        .await?;
    let begin = Instant::now();
    let answer = infra.browser().sign_in(&password).await?;
    assert_eq!(refusal(&answer), refused(503, "not_ready"));
    assert!(begin.elapsed() < Duration::from_secs(5), "too late");
    // NOTE: no message shows the header, because its value would be the secret of a session.
    assert!(answer.headers("set-cookie").is_empty(), "a cookie");
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 0);
    let failures = infra.database.number(FAILURES).await?;
    assert_eq!(failures, 1, "the count is saved before the check");

    // The change waits until the late answer is over, so the next sign-in also shows that nothing stays behind.
    sqlx::raw_sql("DROP TRIGGER answer_late ON access.local_accounts")
        .execute(&infra.database.pool)
        .await?;
    let browser = signed_in_browser(&infra, &password).await?;
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 1);
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// The same change answers after 8 s, because the command first makes a hash, which a busy computer does slowly.
const LATE_COMMAND: &str = "
    CREATE FUNCTION access.answer_late() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        PERFORM pg_sleep(8);
        RETURN new;
    END $$;
    CREATE TRIGGER answer_late BEFORE UPDATE ON access.local_accounts
        FOR EACH ROW WHEN (new.failed_attempts = 0) EXECUTE FUNCTION access.answer_late();";

/// The command does not wait for a late answer, and the change that it gave up is not saved.
#[tokio::test]
async fn container_the_command_ends_in_time_when_the_database_answers_late() -> TestResult {
    let infra = Infra::start("late_command").await?;
    let password = infra.set_password()?;
    sqlx::raw_sql(LATE_COMMAND)
        .execute(&infra.database.pool)
        .await?;
    let begin = Instant::now();
    let output = command(&infra.database.url, &["set-password"])?;
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(begin.elapsed() < Duration::from_secs(6), "too late: {said}");
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("no answer in time"), "{said}");
    assert!(output.stdout.is_empty(), "the command showed text");

    sqlx::raw_sql("DROP TRIGGER answer_late ON access.local_accounts")
        .execute(&infra.database.pool)
        .await?;
    let browser = signed_in_browser(&infra, &password).await?;
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

const LAST_MINUTE: &str = "UPDATE access.sessions SET
    signed_in_at = now() - interval '11 hours 59 minutes', expires_at = now() + interval '1 minute'";

#[tokio::test]
async fn container_a_session_works_until_its_last_minute() -> TestResult {
    let infra = Infra::start("last_minute").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    infra.database.change(LAST_MINUTE).await?;
    let current = browser.get(CURRENT).await?;
    assert_eq!(current.status, 200, "{current:?}");
    let mut expected = administrator();
    expected["is_recent"] = false.into();
    assert_eq!(current.json()?, expected);
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// `set-password` when the reader of its standard output (`is_output_closed`) or of its standard error is gone.
fn command_without_a_reader(database_url: &str, is_output_closed: bool) -> TestResult<Output> {
    // The reader goes away before the program starts, so each write to this stream fails.
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let mut program = Command::new(env!("CARGO_BIN_EXE_infra-server"));
    program
        .arg("set-password")
        .env_clear()
        .env("DATABASE_URL", database_url);
    if is_output_closed {
        program.stdout(writer);
    } else {
        program.stderr(writer);
    }
    Ok(program.output()?)
}

/// The new password counts before the command shows it, so a failed write must not look like a success or a crash.
#[tokio::test]
async fn container_the_command_says_when_it_cannot_show_the_password() -> TestResult {
    let database = Database::create("no_reader").await?;
    sqlx::migrate!().run(&database.pool).await?;

    let output = command_without_a_reader(&database.url, true)?;
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("run this again"), "{said}");
    assert!(!said.contains("panicked"), "{said}");

    let output = command_without_a_reader(&database.url, false)?;
    assert_eq!(output.status.code(), Some(0), "nobody reads the notice");
    // NOTE: no message shows the standard output, because CodeQL refuses a secret in the output of a test too.
    let shown = String::from_utf8(output.stdout).map_err(|_| "the output is no text")?;
    let has_password = shown.trim_end().len() == PASSWORD_LENGTH;
    assert!(has_password, "the password is on the standard output");
    database.remove().await
}
