//! What only the tables can show: one transaction for the changes that belong together, no lock, and unique rows.

use super::{SESSION_ROWS, TestResult, secrets, signed_in_browser};
use crate::running_infra::{Database, Infra, command};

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
