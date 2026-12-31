//! Finds each row that the Server or the command changed without a History entry in the same transaction.

mod exceptions;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use sqlx::{PgExecutor, PgPool};
use tokio::time::sleep;

use super::TestResult;
use crate::contract;
use exceptions::EXCEPTIONS;
pub use exceptions::Exception;

/// The `application_name` of each connection of a test. The guard ignores what such a connection changes.
pub const TEST_CONNECTION: &str = "infra-tests";

/// NOTE: the Server writes in several tables at the same time, so a wait for one lock with another one can stop both for good.
const LOCK_ALL: &str = "DO $$ BEGIN
    EXECUTE (SELECT format('LOCK TABLE %s IN SHARE ROW EXCLUSIVE MODE NOWAIT',
            string_agg(format('%I.%I', schemaname, tablename), ', '))
        FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'test_guard', 'river'));
    END $$;";
const LOCK_LIMIT: Duration = Duration::from_secs(20);
/// PostgreSQL says that another transaction has the lock.
const LOCK_NOT_AVAILABLE: &str = "55P03";

// An entry notes its transaction. At the commit, each changed row of each table asks for the note.
// NOTE: not `xmin` of the entry, because an entry in a savepoint has another one.
// The schema `river` has only the jobs of River, which nobody sees.
const GUARD: &str = "
    CREATE SCHEMA test_guard;
    CREATE TABLE test_guard.exceptions (
        table_name text NOT NULL, change text NOT NULL, columns text[] NOT NULL, reason text NOT NULL);
    CREATE TABLE test_guard.missing (table_name text NOT NULL, change text NOT NULL);

    CREATE FUNCTION test_guard.note_entry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        PERFORM set_config('test_guard.entry_of', pg_current_xact_id()::text, true);
        RETURN NULL;
    END $$;

    CREATE FUNCTION test_guard.check_row() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE changed text := format('%s.%s', TG_TABLE_SCHEMA, TG_TABLE_NAME);
    BEGIN
        IF current_setting('application_name') = 'infra-tests'
            OR current_setting('test_guard.entry_of', true)
                IS NOT DISTINCT FROM pg_current_xact_id()::text
        THEN RETURN NULL;
        END IF;
        IF EXISTS (SELECT FROM test_guard.exceptions AS one
            WHERE one.table_name = changed AND one.change = TG_OP AND (TG_OP <> 'UPDATE'
                OR to_jsonb(OLD) - one.columns = to_jsonb(NEW) - one.columns))
        THEN RETURN NULL;
        END IF;
        INSERT INTO test_guard.missing VALUES (changed, TG_OP);
        RETURN NULL;
    END $$;

    -- Named also with an entry, because no code of the Server empties a table.
    CREATE FUNCTION test_guard.note_truncate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        IF current_setting('application_name') <> 'infra-tests' THEN
            INSERT INTO test_guard.missing
            VALUES (format('%s.%s', TG_TABLE_SCHEMA, TG_TABLE_NAME), TG_OP);
        END IF;
        RETURN NULL;
    END $$;

    DO $$ DECLARE one record; BEGIN
        FOR one IN SELECT schemaname, tablename FROM pg_tables
            WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'test_guard', 'river')
        LOOP
            EXECUTE format('CREATE CONSTRAINT TRIGGER test_guard_row
                AFTER INSERT OR UPDATE OR DELETE ON %I.%I DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW EXECUTE FUNCTION test_guard.check_row()',
                one.schemaname, one.tablename);
            EXECUTE format('CREATE TRIGGER test_guard_truncate AFTER TRUNCATE ON %I.%I
                FOR EACH STATEMENT EXECUTE FUNCTION test_guard.note_truncate()',
                one.schemaname, one.tablename);
        END LOOP;
        -- A database from before the History has no entries, so each change is without one.
        IF to_regclass('history.entries') IS NOT NULL THEN
            CREATE TRIGGER test_guard_entry AFTER INSERT ON history.entries
                FOR EACH ROW EXECUTE FUNCTION test_guard.note_entry();
        END IF;
    END $$;";

/// Each word of each entry, as `person host_command`.
const WORDS: &str = "SELECT DISTINCT 'action ' || action FROM history.entries
    UNION SELECT DISTINCT 'person ' || person FROM history.entries";

/// Each table that `GUARD` would watch and that has no trigger for its rows.
const WITHOUT_GUARD: &str =
    "SELECT format('%s.%s', one.schemaname, one.tablename) FROM pg_tables AS one
    WHERE one.schemaname NOT IN ('pg_catalog', 'information_schema', 'test_guard', 'river')
        AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgname = 'test_guard_row'
            AND tgrelid = format('%I.%I', one.schemaname, one.tablename)::regclass)
    ORDER BY 1";

/// Watches each table that the database has now. Call it when the Server ran its migrations.
pub async fn install(pool: &PgPool) -> TestResult {
    assert!(GUARD.contains(&format!("'{TEST_CONNECTION}'")));
    // One transaction, because the Server writes at once: a change between the two would look like one without its exception.
    let begin = Instant::now();
    let mut transaction = loop {
        let mut transaction = pool.begin().await?;
        let Err(error) = sqlx::raw_sql(LOCK_ALL).execute(&mut *transaction).await else {
            break transaction;
        };
        let code = error.as_database_error().and_then(|error| error.code());
        if code.as_deref() != Some(LOCK_NOT_AVAILABLE) || begin.elapsed() > LOCK_LIMIT {
            return Err(error.into());
        }
        transaction.rollback().await?;
        sleep(Duration::from_millis(10)).await;
    };
    sqlx::raw_sql(GUARD).execute(&mut *transaction).await?;
    for exception in &EXCEPTIONS {
        permit(&mut *transaction, exception).await?;
    }
    Ok(transaction.commit().await?)
}

/// Adds an exception for this database only, for a test that plants such a change.
pub async fn permit(database: impl PgExecutor<'_>, exception: &Exception) -> TestResult {
    assert!(!exception.reason.is_empty(), "an exception has a reason");
    let columns: Vec<String> = exception
        .columns
        .iter()
        .map(|&one| one.to_owned())
        .collect();
    sqlx::query("INSERT INTO test_guard.exceptions VALUES ($1, $2, $3, $4)")
        .bind(exception.table)
        .bind(exception.change)
        .bind(columns)
        .bind(exception.reason)
        .execute(database)
        .await?;
    Ok(())
}

/// Each change without an entry since the last call, as `access.sessions INSERT`. The call forgets them.
pub async fn changes_without_entry(pool: &PgPool) -> TestResult<BTreeSet<String>> {
    let found = "DELETE FROM test_guard.missing RETURNING table_name || ' ' || change";
    let found: Vec<String> = sqlx::query_scalar(found).fetch_all(pool).await?;
    Ok(found.into_iter().collect())
}

/// Each table that came after `install`, as `access.sessions`. The guard sees no change of its rows.
pub async fn tables_without_guard(pool: &PgPool) -> TestResult<Vec<String>> {
    Ok(sqlx::query_scalar(WITHOUT_GUARD).fetch_all(pool).await?)
}

/// The end of each test with `Infra`: each change has its entry, and the contract has each word of each entry.
/// NOTE: the interface refuses a page with a word that the contract does not have, and nobody can remove the entry.
pub async fn check(pool: &PgPool) -> TestResult {
    let missing = changes_without_entry(pool).await?;
    assert!(missing.is_empty(), "no History entry for: {missing:?}");
    let unwatched = tables_without_guard(pool).await?;
    assert!(unwatched.is_empty(), "nobody watches: {unwatched:?}");
    let contract = contract::file()?;
    let actions = contract::history_actions(&contract)?;
    let persons = contract::history_persons(&contract)?;
    let actions = actions.iter().map(|action| format!("action {action}"));
    let persons = persons.iter().map(|person| format!("person {person}"));
    let known: BTreeSet<String> = actions.chain(persons).collect();
    let written: Vec<String> = sqlx::query_scalar(WORDS).fetch_all(pool).await?;
    let written: BTreeSet<String> = written.into_iter().collect();
    let unknown: Vec<_> = written.difference(&known).collect();
    assert!(unknown.is_empty(), "not in the contract: {unknown:?}");
    Ok(())
}
