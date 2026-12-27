//! The withdrawal of a proof: it ends at once, one time, and nothing else of its row changes.

use serde_json::{Value, json};
use uuid::Uuid;

use super::list::row;
use super::{
    CREATED, IDENTITY_CREATED, PROOF_ROWS, PROOFS, THREE_MACHINES, WITHDRAWN, list, new_proof,
    withdraw,
};
use crate::history::{PASSWORD_SET, SIGN_IN, entries};
use crate::machines::{delay, wait_for_delayed_write};
use crate::running_infra::{Browser, Infra};
use crate::{TestResult, refusal, refused, secrets, signed_in_browser};

const END_NOW: &str = "UPDATE machines.join_proofs SET created_at = now() - interval '1 day',
    expires_at = now() - interval '1 second' WHERE id = $1";
const WITHDRAWN_AFTER: &str =
    "SELECT (extract(epoch FROM withdrawn_at - $2::timestamptz) * 1000000)::bigint
    FROM machines.join_proofs WHERE id = $1";
const NOW: &str = "SELECT clock_timestamp()::text";

#[tokio::test]
async fn container_a_withdrawn_proof_ends_at_once() -> TestResult {
    let infra = Infra::start("withdraw").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let stays = new_proof(&mut browser, &infra.database, "1 day").await?;
    let ends = new_proof(&mut browser, &infra.database, "7 days").await?;
    let used = sqlx::query(THREE_MACHINES).bind(ends.id).execute(pool);
    assert_eq!(used.await?.rows_affected(), 1);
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

    let mut as_withdrawn = list(&mut browser).await?[1].clone();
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
    // The end date, the start and the number of Machines stay.
    as_withdrawn["withdrawn_at"] = listed[1]["withdrawn_at"].clone();
    as_withdrawn["is_valid"] = json!(false);
    assert_eq!(listed[1], as_withdrawn);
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

/// The second withdrawal waits for the first one, and finds a proof that is not valid any more.
#[tokio::test]
async fn container_two_withdrawals_at_the_same_time_are_one_change() -> TestResult {
    let infra = Infra::start("two_withdrawals").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let mut other = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let is_withdrawal = "UPDATE OF withdrawn_at ON machines.join_proofs";
    delay(&infra, is_withdrawal, 1.0).await?;
    let (first, second) = tokio::join!(withdraw(&mut browser, &infra, proof.id), async {
        wait_for_delayed_write(&infra).await?;
        withdraw(&mut other, &infra, proof.id).await
    });
    assert_eq!((first?.status, second?.status), (204, 204));
    let entries = entries(&infra).await?;
    let withdrawn = entries.iter().filter(|one| *one == WITHDRAWN).count();
    assert_eq!(withdrawn, 1, "{entries:?}");
    let mut secrets = secrets(&[&password], &[&browser, &other]);
    secrets.extend(proof.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
