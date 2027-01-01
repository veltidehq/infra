//! The History: one entry for each change, the time of an entry, each action of the contract, and the proof of the guard.

mod list;
mod protected;
mod refused;
pub mod saved_together;

use serde_json::json;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use super::{CURRENT, SESSION_ROWS, TestResult, secrets, signed_in_browser};
use crate::contract;
use crate::joining::{self, IDENTITY_CREATED};
use crate::machines;
use crate::running_infra::{Infra, guard};

pub const PASSWORD_SET: &str = "password_set host_command done";
pub const SIGN_IN: &str = "sign_in local_account done";
const SIGN_OUT: &str = "sign_out local_account done";

/// Each entry, the oldest first, as `sign_in local_account done` or `sign_out not_signed_in refused wrong_origin`.
pub const ENTRIES: &str = "SELECT concat_ws(' ', action, person, result, refusal,
        CASE WHEN is_limit_reached THEN 'limit_reached' END)
    FROM history.entries ORDER BY occurred_at, id";
/// The clock of the database in microseconds.
const NOW: &str = "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint";
/// Without the entry of the first start, which is older than the first question of a test.
const TIMES: &str = "SELECT (extract(epoch FROM occurred_at) * 1000000)::bigint
    FROM history.entries WHERE action <> 'server_identity_created'";
/// No other column, so an entry has no address and no header. The reason of an accepted risk is its only text of a request.
const COLUMNS: &str = "SELECT string_agg(column_name::text, ' ' ORDER BY column_name)
    FROM information_schema.columns WHERE table_schema = 'history' AND table_name = 'entries'";
const ROWS: &str = "SELECT string_agg(entry::text, ' ') FROM history.entries AS entry";

/// The `DELETE` of a sign-out finds no row, as when another request ended the session a moment before.
const SESSION_IS_GONE: &str = "
    CREATE FUNCTION access.find_no_session() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        RETURN NULL;
    END $$;
    CREATE TRIGGER find_no_session BEFORE DELETE ON access.sessions
        FOR EACH ROW EXECUTE FUNCTION access.find_no_session();";

/// The first change of a sign-in and of the command waits here, as it waits for a lock of the other one.
const WAIT: &str = "
    CREATE FUNCTION access.wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        PERFORM pg_sleep(0.3);
        RETURN new;
    END $$;
    CREATE TRIGGER wait BEFORE INSERT OR UPDATE ON access.local_accounts
        FOR EACH ROW WHEN (new.failed_attempts = 0) EXECUTE FUNCTION access.wait();";
// `signed_in_at` and `password_set_at` are `now()`, which is the start of the transaction, before the wait.
const AFTER_SIGN_IN: &str = "
    SELECT (extract(epoch FROM entry.occurred_at - one.signed_in_at) * 1000)::bigint
    FROM history.entries AS entry, access.sessions AS one WHERE entry.action = 'sign_in'";
const AFTER_PASSWORD: &str = "
    SELECT (extract(epoch FROM entry.occurred_at - one.password_set_at) * 1000)::bigint
    FROM history.entries AS entry, access.local_accounts AS one
    WHERE entry.action = 'password_set'";

pub async fn entries(infra: &Infra) -> TestResult<Vec<String>> {
    let entries = sqlx::query_scalar(ENTRIES).fetch_all(&infra.database.pool);
    Ok(entries.await?)
}

#[tokio::test]
async fn container_each_change_has_one_entry() -> TestResult {
    let infra = Infra::start("each_change").await?;
    let (own, pool) = (infra.url.clone(), &infra.database.pool);
    let first_start = [IDENTITY_CREATED];
    assert_eq!(entries(&infra).await?, first_start, "the start");
    let before = infra.database.number(NOW).await?;

    let old = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &old).await?;
    // The second sign-in also ends the session that the browser sent, and is still one change.
    let again = browser.sign_in(&old).await?;
    assert_eq!(again.status, 201, "{again:?}");
    let out = browser.send("DELETE", CURRENT, &[&own]).await?;
    assert_eq!(out.status, 204, "{out:?}");
    let mut done = vec![IDENTITY_CREATED, PASSWORD_SET, SIGN_IN, SIGN_IN, SIGN_OUT];
    assert_eq!(entries(&infra).await?, done);

    // No change, no entry.
    let mut other = signed_in_browser(&infra, &old).await?;
    done.push(SIGN_IN);
    sqlx::raw_sql(SESSION_IS_GONE).execute(pool).await?;
    let out = other.send("DELETE", CURRENT, &[&own]).await?;
    assert_eq!(out.status, 204, "{out:?}");
    assert_eq!(entries(&infra).await?, done, "this sign-out ended nothing");
    sqlx::raw_sql("DROP TRIGGER find_no_session ON access.sessions")
        .execute(pool)
        .await?;

    // The command also ends the open session, and is still one change.
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 1);
    let new = infra.set_password()?;
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 0);
    done.push(PASSWORD_SET);
    assert_eq!(entries(&infra).await?, done);
    let after = infra.database.number(NOW).await?;

    let times: Vec<i64> = sqlx::query_scalar(TIMES).fetch_all(pool).await?;
    let is_from_the_database = times.iter().all(|time| (before..=after).contains(time));
    assert!(is_from_the_database, "{before} {times:?} {after}");
    let columns = "action id is_limit_reached longest_months machine_id occurred_at person reason refusal result until vulnerability_id";
    assert_eq!(infra.database.text(COLUMNS).await?, columns);
    let rows = infra.database.text(ROWS).await?;
    let secrets = secrets(&[&old, &new], &[&browser, &other]);
    let has_secret = secrets.iter().any(|secret| rows.contains(secret.as_str()));
    assert!(!has_secret, "an entry has a password or a cookie value");
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// With `now()`, an entry would have a time from before an earlier change of the request that it waited for.
#[tokio::test]
async fn container_an_entry_has_the_time_after_a_wait() -> TestResult {
    let infra = Infra::start("after_a_wait").await?;
    sqlx::raw_sql(WAIT).execute(&infra.database.pool).await?;
    let password = infra.set_password()?;
    let browser = signed_in_browser(&infra, &password).await?;
    for (change, after) in [
        ("a new password", AFTER_PASSWORD),
        ("a sign-in", AFTER_SIGN_IN),
    ] {
        let milliseconds = infra.database.number(after).await?;
        assert!(milliseconds >= 300, "{change}: {milliseconds} ms");
    }
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

const ACCOUNT: &str = "INSERT INTO access.local_accounts (id, password_salt, password_hash)
    VALUES (gen_random_uuid(), sha256('a salt'), sha256('a hash'))";
const SESSION: &str = "INSERT INTO access.sessions (id, local_account_id, token_hash, expires_at)
    SELECT gen_random_uuid(), id, sha256(uuid_send(gen_random_uuid())), now() + interval '1 hour'
    FROM access.local_accounts";
const ENTRY: &str = "INSERT INTO history.entries (id, action, person, result)
    VALUES (gen_random_uuid(), 'sign_in', 'local_account', 'done')";
const NEW_HASH: &str = "UPDATE access.local_accounts SET password_hash = sha256(password_hash)";
const COUNT: &str = "UPDATE access.local_accounts SET failed_attempts = 3, blocked_until = now()";
const COUNT_AND_MORE: &str =
    "UPDATE access.local_accounts SET failed_attempts = 4, password_set_at = now()";
const END_SESSIONS: &str = "DELETE FROM access.sessions";
const SAME_VALUES: &str = "UPDATE access.sessions SET id = id";
const EMPTY_SESSIONS: &str = "TRUNCATE access.sessions";

/// Each transaction that a connection without the name of a test commits, and what the guard says then.
const PLANTED: [(&[&str], &[&str]); 14] = [
    (&[ACCOUNT], &["access.local_accounts INSERT"]),
    (&[SESSION], &["access.sessions INSERT"]),
    (&[NEW_HASH], &["access.local_accounts UPDATE"]),
    // The named exception, and a change that is more than the exception.
    (&[COUNT], &[]),
    (&[COUNT_AND_MORE], &["access.local_accounts UPDATE"]),
    // An entry in the same transaction, after the change or before it.
    (&[SESSION, ENTRY], &[]),
    (&[ENTRY, END_SESSIONS, SESSION], &[]),
    // An entry of another transaction is not the entry of this change.
    (&[ENTRY], &[]),
    (&[END_SESSIONS], &["access.sessions DELETE"]),
    (
        &[SESSION, NEW_HASH],
        &["access.local_accounts UPDATE", "access.sessions INSERT"],
    ),
    // Also a change that leaves each value as it was.
    (&[SAME_VALUES], &["access.sessions UPDATE"]),
    // An entry in a savepoint that stays is in the same transaction, with another `xmin`.
    (&[SESSION, "SAVEPOINT one", ENTRY, "RELEASE one"], &[]),
    // No code of the Server empties a table, so an entry does not permit it.
    (&[EMPTY_SESSIONS], &["access.sessions TRUNCATE"]),
    (&[ENTRY, EMPTY_SESSIONS], &["access.sessions TRUNCATE"]),
];

/// The proof that the guard of each test with `Infra` can fail, and that it names the table and the change.
#[tokio::test]
async fn container_the_guard_names_a_change_without_an_entry() -> TestResult {
    let infra = Infra::start("guard").await?;
    let pool = &infra.database.pool;
    // Without the name of a test, so for the guard this connection is the Server or the command.
    let mut unnamed = PgConnection::connect(&infra.database.url).await?;
    for (statements, expected) in PLANTED {
        let mut transaction = unnamed.begin().await?;
        for statement in statements {
            sqlx::query(*statement).execute(&mut *transaction).await?;
        }
        transaction.commit().await?;
        let found = guard::changes_without_entry(pool).await?;
        let found: Vec<_> = found.iter().map(String::as_str).collect();
        assert_eq!(found, expected, "{statements:?}");
    }

    // An entry that is rolled back does not count, and a change that is rolled back needs none.
    let mut transaction = unnamed.begin().await?;
    sqlx::query(SESSION).execute(&mut *transaction).await?;
    let mut inner = transaction.begin().await?;
    sqlx::query(ENTRY).execute(&mut *inner).await?;
    inner.rollback().await?;
    transaction.commit().await?;
    let found = guard::changes_without_entry(pool).await?;
    assert_eq!(Vec::from_iter(found), ["access.sessions INSERT"]);
    let mut transaction = unnamed.begin().await?;
    sqlx::query(SESSION).execute(&mut *transaction).await?;
    transaction.rollback().await?;
    // A test changes rows directly to prepare a state, which is no change of the Server.
    sqlx::query(SESSION).execute(pool).await?;
    assert!(guard::changes_without_entry(pool).await?.is_empty());

    // The guard got its triggers at the start, so it does not watch a table that comes later.
    assert!(guard::tables_without_guard(pool).await?.is_empty());
    sqlx::query("CREATE TABLE access.later ()")
        .execute(pool)
        .await?;
    let unwatched = guard::tables_without_guard(pool).await?;
    assert_eq!(unwatched, ["access.later"]);
    sqlx::query("DROP TABLE access.later").execute(pool).await?;

    // After all this, the real command still passes the guard at the stop.
    unnamed.close().await?;
    let password = infra.set_password()?;
    infra.stop_without_a_secret_in_the_log(&[password]).await
}

/// An open Finding of a Machine, as an evaluation saves it.
const FINDING: &str = "WITH list AS (INSERT INTO findings.lists (digest, findings)
        VALUES (sha256('a'), '[{\"id\": \"CVE-1\", \"severity\": \"High\", \"fix\": \"held\"}]') RETURNING id)
    INSERT INTO findings.findings (machine_id, source_package, state, since, packages, list_id)
    SELECT $1, 'openssl', 'open', now(), '[]', id FROM list";
const ACCEPTANCE: &str = "SELECT id::text FROM findings.acceptances";
const TOMORROW: &str = "SELECT to_char(now() AT TIME ZONE 'UTC' + interval '1 day', 'YYYY-MM-DD')";

/// A later story adds an action to `HistoryAction`. This test then fails until it can do that action too.
#[tokio::test]
async fn container_each_action_of_the_contract_has_an_entry() -> TestResult {
    let actions = contract::history_actions(&contract::file()?)?;
    let infra = Infra::start("each_action").await?;
    let own = infra.url.clone();
    let mut passwords = vec![infra.set_password()?];
    let (mut browsers, mut proofs) = (Vec::new(), Vec::new());
    let count = async |action: &str| -> TestResult<usize> {
        let is_done =
            |one: &&String| one.starts_with(&format!("{action} ")) && one.ends_with(" done");
        Ok(entries(&infra).await?.iter().filter(is_done).count())
    };
    for action in &actions {
        let before = count(action).await?;
        match action.as_str() {
            "password_set" => passwords.push(infra.set_password()?),
            // Only the first start makes the identity, so no running Infra can do this action again.
            "server_identity_created" => {
                assert_eq!(before, 1, "the first start has one entry");
                continue;
            }
            "join_proof_created" | "join_proof_withdrawn" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let proof = joining::new_proof(&mut browser, &infra.database, "7 days").await?;
                if action == "join_proof_withdrawn" {
                    let path = format!("{}/{}", joining::PROOFS, proof.id);
                    let ended = browser.send("DELETE", &path, &[&own]).await?;
                    assert_eq!(ended.status, 204, "{ended:?}");
                }
                proofs.extend(proof.secrets());
                browsers.push(browser);
            }
            "machine_joined" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let proof = joining::new_proof(&mut browser, &infra.database, "7 days").await?;
                let (agent, _) = machines::join(&infra, &proof.token, "web-01").await?;
                proofs.extend(proof.secrets());
                proofs.extend(agent.secrets());
                browsers.push(browser);
            }
            "agent_revoked" | "machine_removed" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let proof = joining::new_proof(&mut browser, &infra.database, "7 days").await?;
                let (agent, joined) = machines::join(&infra, &proof.token, "web-01").await?;
                let identity = if action == "agent_revoked" {
                    "/identity"
                } else {
                    ""
                };
                let path = format!("/api/v1/machines/{}{identity}", joined.machine_id);
                let ended = browser.send("DELETE", &path, &[&own]).await?;
                assert_eq!(ended.status, 204, "{ended:?}");
                proofs.extend(proof.secrets());
                proofs.extend(agent.secrets());
                browsers.push(browser);
            }
            "record_continued" | "replacement_declined" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let proof = joining::new_proof(&mut browser, &infra.database, "7 days").await?;
                // Another hardware for each action, or the second question is about a Machine of the first one.
                let hardware = Uuid::now_v7().to_string();
                let mut joined = Vec::new();
                for name in ["web-01", "web-01"] {
                    let hardware = Some(hardware.as_str());
                    let join = machines::join_on(&infra, &proof.token, name, hardware);
                    let (agent, machine) = join.await?;
                    proofs.extend(agent.secrets());
                    joined.push(machine.machine_id);
                }
                let path = format!("/api/v1/machines/{}/replacement", joined[1]);
                let answer = if action == "record_continued" {
                    let body = format!(r#"{{"machine_id": "{}"}}"#, joined[0]);
                    browser.send_json("POST", &path, &body).await?
                } else {
                    browser.send("DELETE", &path, &[&own]).await?
                };
                assert_eq!(answer.status, 204, "{answer:?}");
                proofs.extend(proof.secrets());
                browsers.push(browser);
            }
            "identity_conflict" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let proof = joining::new_proof(&mut browser, &infra.database, "7 days").await?;
                let (agent, joined) = machines::join(&infra, &proof.token, "web-01").await?;
                machines::open_one_session_two_times(&infra, &agent, &joined).await?;
                proofs.extend(proof.secrets());
                proofs.extend(agent.secrets());
                browsers.push(browser);
            }
            "acceptance_limit_changed" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let (path, body) = (
                    "/api/v1/settings/accepted-risks",
                    r#"{"longest_months": 3}"#,
                );
                let changed = browser.send_json("PUT", path, body).await?;
                assert_eq!(changed.status, 204, "{changed:?}");
                browsers.push(browser);
            }
            "risk_ended" => {
                // The action before this one accepted it.
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let id = infra.database.text(ACCEPTANCE).await?;
                let path = format!("/api/v1/vulnerabilities/CVE-1/acceptances/{id}");
                let ended = browser.send("DELETE", &path, &[&own]).await?;
                assert_eq!(ended.status, 204, "{ended:?}");
                browsers.push(browser);
            }
            "risk_accepted" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                let proof = joining::new_proof(&mut browser, &infra.database, "7 days").await?;
                let (agent, joined) = machines::join(&infra, &proof.token, "web-01").await?;
                let finding = sqlx::query(FINDING).bind(joined.machine_id);
                finding.execute(&infra.database.pool).await?;
                let body = json!({"machine_ids": [joined.machine_id.to_string()], "reason": "Payment freeze",
                    "until": infra.database.text(TOMORROW).await?});
                let path = "/api/v1/vulnerabilities/CVE-1/acceptances";
                let accepted = browser.send_json("POST", path, &body.to_string()).await?;
                assert_eq!(accepted.status, 200, "{accepted:?}");
                proofs.extend(proof.secrets());
                proofs.extend(agent.secrets());
                browsers.push(browser);
            }
            "sign_in" | "sign_out" => {
                let password = passwords.last().ok_or("no password")?;
                let mut browser = signed_in_browser(&infra, password).await?;
                if action == "sign_out" {
                    let out = browser.send("DELETE", CURRENT, &[&own]).await?;
                    assert_eq!(out.status, 204, "{out:?}");
                }
                browsers.push(browser);
            }
            unknown => return Err(format!("this test cannot do {unknown}: add it here").into()),
        }
        assert_eq!(count(action).await?, before + 1, "{action}");
    }
    let passwords: Vec<_> = passwords.iter().map(String::as_str).collect();
    let mut secrets = secrets(&passwords, &Vec::from_iter(&browsers));
    secrets.extend(proofs);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
