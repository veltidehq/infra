//! PostgreSQL refuses to change or delete an entry, also for the owner of the table and for a superuser.
//! Limit: the owner can remove the protection, for example with `ALTER TABLE`. The README says so.

use sqlx::{AssertSqlSafe, PgPool};

use super::entries;
use crate::running_infra::Infra;
use crate::{CURRENT, TestResult, refusal, refused, secrets, signed_in_browser, wrong_password};

const TABLE: &str = "history.entries";
/// The same columns, checks and rows without the protection, for the proof that a statement changes rows.
const COPY: &str = "history.entries_without_protection";

const CHANGES: [&str; 9] = [
    "UPDATE history.entries SET action = 'sign_out'",
    // Each other column, because a trigger can be for some columns only.
    "UPDATE history.entries SET id = gen_random_uuid(), occurred_at = now(),
        person = 'local_account', result = 'refused', refusal = 'forbidden', is_limit_reached = true",
    // The values stay, and the version of each row changes.
    "UPDATE history.entries SET id = id",
    "DELETE FROM history.entries",
    "TRUNCATE history.entries",
    "TRUNCATE history.entries RESTART IDENTITY CASCADE",
    "INSERT INTO history.entries SELECT * FROM history.entries
        ON CONFLICT (id) DO UPDATE SET action = 'sign_out'",
    "MERGE INTO history.entries AS entry USING (SELECT 1) AS one ON true
        WHEN MATCHED THEN UPDATE SET action = 'sign_out'",
    "MERGE INTO history.entries AS entry USING (SELECT 1) AS one ON true
        WHEN MATCHED THEN DELETE",
];

async fn run(pool: &PgPool, statement: String) -> TestResult {
    sqlx::query(AssertSqlSafe(statement)).execute(pool).await?;
    Ok(())
}

/// Each row of a table with its version, which each write changes.
async fn rows(pool: &PgPool, table: &str) -> TestResult<Vec<(String, String)>> {
    let rows = format!("SELECT entry::text, xmin::text FROM {table} AS entry ORDER BY id");
    Ok(sqlx::query_as(AssertSqlSafe(rows)).fetch_all(pool).await?)
}

/// Runs one statement as the database user of the Server, in a transaction of its own.
async fn attempt(
    pool: &PgPool,
    statement: &str,
    is_replica: bool,
) -> TestResult<Result<(), sqlx::Error>> {
    let mut transaction = pool.begin().await?;
    if is_replica {
        // Switches the usual triggers off. Only a superuser can do it, and the user of the Compose file is one.
        let replica = sqlx::query("SET LOCAL session_replication_role = replica");
        let set = replica.execute(&mut *transaction).await;
        set.map_err(|error| format!("this test needs a superuser as the database user: {error}"))?;
    }
    let statement = sqlx::query(AssertSqlSafe(statement.to_owned()));
    if let Err(refusal) = statement.execute(&mut *transaction).await {
        return Ok(Err(refusal));
    }
    transaction.commit().await?;
    Ok(Ok(()))
}

#[tokio::test]
async fn container_the_database_refuses_to_change_an_entry() -> TestResult {
    let infra = Infra::start("protected").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let wrong = infra.browser().sign_in(&wrong_password()).await?;
    assert_eq!(refusal(&wrong), refused(401, "sign_in_refused"));
    let mut browser = signed_in_browser(&infra, &password).await?;
    let entries_before = rows(pool, TABLE).await?;
    assert_eq!(
        entries_before.len(),
        4,
        "the identity, the password, a refusal and a sign-in"
    );

    for statement in CHANGES {
        for is_replica in [false, true] {
            let case = format!("{statement} (replica: {is_replica})");
            // The statement changes a copy, so a refusal below is not a mistake in the statement.
            run(
                pool,
                format!("CREATE TABLE {COPY} (LIKE {TABLE} INCLUDING ALL)"),
            )
            .await?;
            run(pool, format!("INSERT INTO {COPY} SELECT * FROM {TABLE}")).await?;
            let copy_before = rows(pool, COPY).await?;
            assert_eq!(copy_before.len(), 4, "{case}");
            attempt(pool, &statement.replace(TABLE, COPY), is_replica).await??;
            assert_ne!(rows(pool, COPY).await?, copy_before, "{case}");
            run(pool, format!("DROP TABLE {COPY}")).await?;

            let refused = attempt(pool, statement, is_replica).await?;
            // The code of the trigger, because another error of PostgreSQL is not this refusal.
            let code = match &refused {
                Err(sqlx::Error::Database(error)) => error.code().map(String::from),
                _ => None,
            };
            assert_eq!(code.as_deref(), Some("42501"), "{case}: {refused:?}");
            assert_eq!(rows(pool, TABLE).await?, entries_before, "{case}");
        }
    }

    // A new entry still goes in, and the entries from before it stay as they were.
    let out = browser.send("DELETE", CURRENT, &[&infra.url]).await?;
    assert_eq!(out.status, 204, "{out:?}");
    let after = rows(pool, TABLE).await?;
    assert_eq!(after.len(), 5);
    assert!(entries_before.iter().all(|entry| after.contains(entry)));
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// An entry that the page or a later export cannot explain: a value that Infra does not know, or half a refusal.
const WITHOUT_MEANING: [(&str, &str); 10] = [
    // NOTE: a `CHECK` accepts NULL, so each of these four needs `NOT NULL` too.
    ("no action", "NULL, 'local_account', 'done', NULL, false"),
    ("no person", "'sign_in', NULL, 'done', NULL, false"),
    ("no result", "'sign_in', 'local_account', NULL, NULL, false"),
    (
        "no answer about the limit",
        "'sign_in', 'local_account', 'done', NULL, NULL",
    ),
    (
        "an unknown action",
        "'machine_added', 'local_account', 'done', NULL, false",
    ),
    (
        "an unknown person",
        "'sign_in', 'root', 'done', NULL, false",
    ),
    (
        "an unknown result",
        "'sign_in', 'local_account', 'maybe', NULL, false",
    ),
    (
        "a change with a refusal",
        "'sign_in', 'local_account', 'done', 'forbidden', false",
    ),
    (
        "a refusal without its code",
        "'sign_in', 'not_signed_in', 'refused', NULL, false",
    ),
    (
        "a change at the limit of refusals",
        "'sign_in', 'local_account', 'done', NULL, true",
    ),
];

/// The default gives the time, so only a statement that names the column can leave it out.
const WITHOUT_TIME: &str = "INSERT INTO history.entries (id, occurred_at, action, person, result)
    VALUES (gen_random_uuid(), NULL, 'sign_in', 'local_account', 'done')";

/// The Machine is not there, so PostgreSQL refuses each of these rows, and the code says why.
const WITH_A_MACHINE: &str = "INSERT INTO history.entries
    (id, action, person, result, refusal, machine_id)
    VALUES (gen_random_uuid(), 'machine_joined', 'agent', $1, $2, gen_random_uuid())";

/// An accepted risk that lacks a part, or a part on another entry. The Machine is not there, as above.
const HALF_A_RISK: [(&str, &str); 7] = [
    (
        "no reason",
        "'risk_accepted', 'done', NULL, gen_random_uuid(), 'CVE-1', NULL, '2027-01-31'",
    ),
    (
        "no end",
        "'risk_accepted', 'done', NULL, gen_random_uuid(), 'CVE-1', 'a', NULL",
    ),
    (
        "no Machine",
        "'risk_accepted', 'done', NULL, NULL, 'CVE-1', 'a', '2027-01-31'",
    ),
    (
        "a refusal with a reason",
        "'risk_accepted', 'refused', 'forbidden', NULL, NULL, 'a', NULL",
    ),
    (
        "an end without its reason",
        "'risk_ended', 'done', NULL, gen_random_uuid(), 'CVE-1', NULL, '2027-01-31'",
    ),
    (
        "a limit without its number",
        "'acceptance_limit_changed', 'done', NULL, NULL, NULL, NULL, NULL",
    ),
    (
        "a removal with a vulnerability",
        "'machine_removed', 'done', NULL, gen_random_uuid(), 'CVE-1', NULL, NULL",
    ),
];

#[tokio::test]
async fn container_the_database_refuses_an_entry_without_meaning() -> TestResult {
    let infra = Infra::start("meaning").await?;
    let pool = &infra.database.pool;
    let insert = |values: &str| {
        let columns = "(id, action, person, result, refusal, is_limit_reached)";
        format!("INSERT INTO {TABLE} {columns} VALUES (gen_random_uuid(), {values})")
    };
    // These two have a meaning, so each refusal below is for the values and not for the statement.
    run(
        pool,
        insert("'sign_in', 'local_account', 'done', NULL, false"),
    )
    .await?;
    run(
        pool,
        insert("'sign_out', 'not_signed_in', 'refused', 'wrong_origin', false"),
    )
    .await?;
    for (name, values) in WITHOUT_MEANING {
        let refused = run(pool, insert(values)).await;
        assert!(refused.is_err(), "the database accepts {name}");
    }
    let refused = run(pool, WITHOUT_TIME.to_owned()).await;
    assert!(refused.is_err(), "the database accepts no time");
    for (result, refusal, code) in [
        // The check of the table: a refusal has no Machine.
        ("refused", Some("proof_ended"), "23514"),
        // The control: a join goes on to the search for its Machine.
        ("done", None, "23503"),
    ] {
        let planted = sqlx::query(WITH_A_MACHINE).bind(result).bind(refusal);
        let error = planted.execute(pool).await.err().ok_or("it is there")?;
        let state = error.as_database_error().and_then(|error| error.code());
        assert_eq!(state.as_deref(), Some(code), "{result} with a Machine");
    }
    for (name, values) in HALF_A_RISK {
        let columns =
            "(id, person, action, result, refusal, machine_id, vulnerability_id, reason, until)";
        let insert = format!(
            "INSERT INTO {TABLE} {columns} VALUES (gen_random_uuid(), 'local_account', {values})"
        );
        let error = sqlx::query(AssertSqlSafe(insert)).execute(pool).await.err();
        let error = error.ok_or(name)?;
        let state = error.as_database_error().and_then(|error| error.code());
        assert_eq!(state.as_deref(), Some("23514"), "{name}");
    }
    assert_eq!(
        entries(&infra).await?.len(),
        3,
        "the identity and the two good ones"
    );
    let password = infra.set_password()?;
    infra.stop_without_a_secret_in_the_log(&[password]).await
}
