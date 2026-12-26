//! The list of the proofs, a withdrawal, and a change that is saved only together with its History entry.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    CREATED, IDENTITY_CREATED, NewProof, PROOF_ROWS, PROOFS, WITHDRAWN, create, create_refusal,
    end_in, list, new_proof, withdraw,
};
use crate::history::saved_together::{COMMIT_FAILS, ENTRY_FAILS, ENTRY_IS_LOST, LOSS, REFUSAL};
use crate::history::{PASSWORD_SET, SIGN_IN, entries};
use crate::running_infra::{Browser, Infra};
use crate::{TestResult, refusal, refused, secrets, signed_in_browser};

/// Moves the times of one proof. Made 60 days before, so that each end is after the start.
const MOVE: &str = "UPDATE machines.join_proofs SET created_at = now() - interval '60 days',
        expires_at = now() + $2::interval, withdrawn_at = now() + $3::interval,
        machine_count = $4
    WHERE id = $1";
/// One proof as the list must have it, without `is_valid`, which the test knows itself.
const LISTED: &str = "SELECT jsonb_build_object('id', id, 'kind', 'agent',
        'created_at', to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        'expires_at', to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        'withdrawn_at', to_char(withdrawn_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        'machine_count', machine_count)::text
    FROM machines.join_proofs WHERE id = $1";
/// The row of one proof with its version, which also changes when a write keeps the values.
const ROW: &str =
    "SELECT one.xmin::text || one::text FROM machines.join_proofs AS one WHERE id = $1";
const END_NOW: &str = "UPDATE machines.join_proofs SET created_at = now() - interval '1 day',
    expires_at = now() - interval '1 second' WHERE id = $1";
const WITHDRAWN_AFTER: &str =
    "SELECT (extract(epoch FROM withdrawn_at - $2::timestamptz) * 1000000)::bigint
    FROM machines.join_proofs WHERE id = $1";
const NOW: &str = "SELECT clock_timestamp()::text";

/// `(name, the end from now, the withdrawal from now, Machines, is valid)`, in the order of the list.
const LISTED_PROOFS: [(&str, &str, Option<&str>, i32, bool); 7] = [
    ("valid, the earliest end", "1 day", None, 0, true),
    ("valid, used", "3 days", None, 3, true),
    ("valid, the latest end", "300 days", None, 1, true),
    (
        "withdrawn 2 hours ago",
        "5 days",
        Some("-2 hours"),
        2,
        false,
    ),
    ("ended 1 day ago", "-1 day", None, 0, false),
    // The end is the earlier one of the two times.
    (
        "withdrawn, then ended",
        "-3 days",
        Some("-10 days"),
        0,
        false,
    ),
    ("ended 29 days ago", "-29 days", None, 5, false),
];
/// An end from more than 30 days ago is not in the list.
const HIDDEN_PROOFS: [(&str, Option<&str>); 2] = [
    ("-30 days -1 minute", None),
    ("5 days", Some("-30 days -1 minute")),
];
const HUNDRED_MORE: &str = "INSERT INTO machines.join_proofs (id, secret_hash, expires_at)
    SELECT gen_random_uuid(), sha256(gen_random_uuid()::text::bytea), now() + interval '1 day'
    FROM generate_series(1, 100)";

/// Each write of a proof answers after 8 s, and the page waits 5 s for an answer.
const LATE_PROOF: &str = "
    CREATE FUNCTION machines.answer_late() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN PERFORM pg_sleep(8); RETURN new; END $$;
    CREATE TRIGGER answer_late BEFORE INSERT OR UPDATE ON machines.join_proofs
        FOR EACH ROW EXECUTE FUNCTION machines.answer_late();";
const NOT_LATE: &str = "DROP FUNCTION machines.answer_late() CASCADE"; // with its trigger

async fn row(infra: &Infra, id: Uuid) -> TestResult<String> {
    let row = sqlx::query_scalar(ROW).bind(id);
    Ok(row.fetch_one(&infra.database.pool).await?)
}

#[tokio::test]
async fn container_the_list_has_no_proof_itself() -> TestResult {
    let infra = Infra::start("list").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    assert_eq!(list(&mut browser).await?, [json!(null); 0], "no proof yet");

    // Made in another order than the list has, so that the order of the rows is not the answer.
    let mut proofs = Vec::new();
    let mut expected = vec![Value::Null; LISTED_PROOFS.len()];
    let places = [4, 0, 6, 2, 5, 1, 3];
    assert_eq!(places.len(), expected.len());
    for place in places {
        let (_, end, withdrawn, machines, is_valid) = LISTED_PROOFS[place];
        let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
        let moved = sqlx::query(MOVE).bind(proof.id).bind(end).bind(withdrawn);
        assert_eq!(moved.bind(machines).execute(pool).await?.rows_affected(), 1);
        let listed: String = sqlx::query_scalar(LISTED)
            .bind(proof.id)
            .fetch_one(pool)
            .await?;
        expected[place] = serde_json::from_str(&listed)?;
        expected[place]["is_valid"] = json!(is_valid);
        proofs.push(proof);
    }
    for (end, withdrawn) in HIDDEN_PROOFS {
        let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
        let moved = sqlx::query(MOVE).bind(proof.id).bind(end).bind(withdrawn);
        assert_eq!(moved.bind(0).execute(pool).await?.rows_affected(), 1);
        proofs.push(proof);
    }

    let listed = list(&mut browser).await?;
    let names = |proofs: &[Value]| -> Vec<&str> {
        let name_of = |one: &Value| {
            let place = expected.iter().position(|known| known["id"] == one["id"]);
            place.map_or("not in the list of the test", |place| {
                LISTED_PROOFS[place].0
            })
        };
        proofs.iter().map(name_of).collect()
    };
    assert_eq!(names(&listed), names(&expected), "the order");
    assert_eq!(listed, expected);
    // The hidden ones stay in the database: no later Create removes a row.
    let rows = i64::try_from(proofs.len())?;
    assert_eq!(infra.database.number(PROOF_ROWS).await?, rows);

    let answer = browser.get(PROOFS).await?;
    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    for (position, form) in proofs.iter().flat_map(NewProof::secrets).enumerate() {
        let shows_it = answer.body.contains(form.as_str());
        assert!(!shows_it, "the list has form {position} of a proof");
    }
    // The list has no pages, so it never hides a valid proof.
    infra.database.change(HUNDRED_MORE).await?;
    let listed = list(&mut browser).await?.len();
    assert_eq!(listed, LISTED_PROOFS.len() + 100);
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proofs.iter().flat_map(NewProof::secrets));
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_withdrawn_proof_ends_at_once() -> TestResult {
    let infra = Infra::start("withdraw").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let stays = new_proof(&mut browser, &infra.database, "1 day").await?;
    let ends = new_proof(&mut browser, &infra.database, "7 days").await?;
    let mut expected = vec![IDENTITY_CREATED, PASSWORD_SET, SIGN_IN, CREATED, CREATED];
    let valid = async |browser: &mut Browser| -> TestResult<Vec<(Uuid, bool)>> {
        let listed = list(browser).await?;
        let state =
            |one: &Value| Some((one["id"].as_str()?.parse().ok()?, one["is_valid"] == true));
        let states: Option<Vec<_>> = listed.iter().map(state).collect();
        Ok(states.ok_or("a proof of the list has no ID")?)
    };
    assert_eq!(
        valid(&mut browser).await?,
        [(stays.id, true), (ends.id, true)]
    );

    let before = infra.database.text(NOW).await?;
    let answer = withdraw(&mut browser, &infra, ends.id).await?;
    assert_eq!((answer.status, answer.body.as_str()), (204, ""));
    expected.push(WITHDRAWN);
    assert_eq!(
        valid(&mut browser).await?,
        [(stays.id, true), (ends.id, false)]
    );
    // The row stays, with the time of the withdrawal by the clock of the database.
    assert_eq!(infra.database.number(PROOF_ROWS).await?, 2);
    let after: i64 = sqlx::query_scalar(WITHDRAWN_AFTER)
        .bind(ends.id)
        .bind(&before)
        .fetch_one(pool)
        .await?;
    assert!(
        (0..5_000_000).contains(&after),
        "withdrawn after {after} µs"
    );
    let listed = list(&mut browser).await?;
    assert!(listed[1]["withdrawn_at"].is_string(), "{:?}", listed[1]);
    assert_eq!(entries(&infra).await?, expected);

    // A proof that is not valid any more: the same answer, no change and no entry.
    let withdrawn = row(&infra, ends.id).await?;
    let answer = withdraw(&mut browser, &infra, ends.id).await?;
    assert_eq!((answer.status, answer.body.as_str()), (204, ""), "again");
    assert_eq!(row(&infra, ends.id).await?, withdrawn, "withdrawn again");
    let ended = sqlx::query(END_NOW).bind(stays.id).execute(pool).await?;
    assert_eq!(ended.rows_affected(), 1);
    let after_its_end = row(&infra, stays.id).await?;
    let answer = withdraw(&mut browser, &infra, stays.id).await?;
    assert_eq!((answer.status, answer.body.as_str()), (204, ""), "ended");
    assert_eq!(row(&infra, stays.id).await?, after_its_end, "after the end");

    let unknown = withdraw(&mut browser, &infra, Uuid::now_v7()).await?;
    assert_eq!(refusal(&unknown), refused(404, "not_found"));
    for no_id in ["not-an-id", "1", "%20", "%FF"] {
        let path = format!("{PROOFS}/{no_id}");
        let answer = browser.send("DELETE", &path, &[&infra.url]).await?;
        assert_eq!(refusal(&answer), refused(400, "invalid_request"), "{no_id}");
    }
    assert_eq!(entries(&infra).await?, expected);

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(stays.secrets());
    secrets.extend(ends.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_proof_and_its_entry_are_saved_together() -> TestResult {
    let infra = Infra::start("proof_together").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    for function in [REFUSAL, LOSS] {
        sqlx::raw_sql(function).execute(pool).await?;
    }
    let before = entries(&infra).await?;
    assert_eq!(before.len(), 4, "{before:?}");
    let valid = row(&infra, proof.id).await?;
    let end = end_in(&infra.database, "7 days").await?;

    for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
        let name = planted.name;
        sqlx::raw_sql(planted.plant).execute(pool).await?;
        let start = Instant::now();
        // No proof: the answer has none, and the database has no new row.
        let answer = create(&mut browser, &end).await?;
        assert_eq!(create_refusal(&answer), refused(503, "not_ready"), "{name}");
        assert_eq!(infra.database.number(PROOF_ROWS).await?, 1, "{name}");
        // The proof stays valid.
        let answer = withdraw(&mut browser, &infra, proof.id).await?;
        assert_eq!(refusal(&answer), refused(503, "not_ready"), "{name}");
        assert_eq!(row(&infra, proof.id).await?, valid, "{name}");
        // The page waits 5 s for each answer before it says that Infra gave none.
        assert!(start.elapsed() < Duration::from_secs(10), "{name}");
        assert_eq!(entries(&infra).await?, before, "{name}");
        sqlx::raw_sql(planted.remove).execute(pool).await?;
    }

    // Without a planted failure each change passes, so each failure above had that cause.
    let second = new_proof(&mut browser, &infra.database, "7 days").await?;
    let answer = withdraw(&mut browser, &infra, proof.id).await?;
    assert_eq!(answer.status, 204, "{answer:?}");
    let mut done = before;
    done.extend([CREATED.to_owned(), WITHDRAWN.to_owned()]);
    assert_eq!(entries(&infra).await?, done);
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(second.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// A change that the page gave up must not happen later: nobody would see the proof, or know that it ended.
#[tokio::test]
async fn container_a_change_that_the_database_answers_late_is_not_saved() -> TestResult {
    let infra = Infra::start("late_proof").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let before = entries(&infra).await?;
    let valid = row(&infra, proof.id).await?;
    let end = end_in(&infra.database, "7 days").await?;
    sqlx::raw_sql(LATE_PROOF).execute(pool).await?;

    let begin = Instant::now();
    let answer = create(&mut browser, &end).await?;
    assert_eq!(create_refusal(&answer), refused(503, "not_ready"));
    assert!(begin.elapsed() < Duration::from_secs(5), "Create");
    let begin = Instant::now();
    let answer = withdraw(&mut browser, &infra, proof.id).await?;
    assert_eq!(refusal(&answer), refused(503, "not_ready"));
    assert!(begin.elapsed() < Duration::from_secs(5), "Withdraw");

    // This waits until both late writes are over.
    sqlx::raw_sql(NOT_LATE).execute(pool).await?;
    assert_eq!(infra.database.number(PROOF_ROWS).await?, 1);
    assert_eq!(row(&infra, proof.id).await?, valid);
    assert_eq!(entries(&infra).await?, before);
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
