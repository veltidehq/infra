//! Wrong passwords: the wait that doubles, the block, and each way in which the count starts again.

use tokio::task::JoinSet;

use super::{
    FAILURES, SESSION_ROWS, TestResult, refusal, refused, secrets, signed_in_browser,
    wrong_password,
};
use crate::running_infra::guard::{self, Exception};
use crate::running_infra::{Answer, Infra};

/// The seconds for which Infra refuses after the failures 3 to 10 in a row.
const WAITS: [i64; 8] = [1, 2, 4, 8, 16, 32, 64, 15 * 60];
const PARALLEL: usize = 20;
/// The clock of the database in milliseconds.
const NOW: &str = "SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint";
const BLOCK_END: &str = "SELECT (extract(epoch FROM max(blocked_until)) * 1000)::bigint \
    FROM access.local_accounts";
// The test moves the end of a block, so that it waits for none and a short block is surely not over.
// The half second shows that `Retry-After` is rounded up, and not to the nearest second.
const EXTEND_BLOCK: &str =
    "UPDATE access.local_accounts SET blocked_until = now() + interval '39.5 seconds'";
const END_BLOCK: &str =
    "UPDATE access.local_accounts SET blocked_until = now() - interval '1 second'";
/// The two clock readings are whole milliseconds.
const ROUNDING: i64 = 5;

/// Sends `number` wrong passwords at the same time, each from a browser of its own.
async fn wrong_attempts(infra: &Infra, number: usize) -> TestResult<Vec<Answer>> {
    let mut requests = JoinSet::new();
    for _ in 0..number {
        let mut browser = infra.browser();
        requests.spawn(async move {
            let answer = browser.sign_in(&wrong_password()).await;
            answer.map_err(|error| error.to_string())
        });
    }
    let mut answers = Vec::new();
    while let Some(answer) = requests.join_next().await {
        answers.push(answer??);
    }
    Ok(answers)
}

async fn assert_failures(infra: &Infra, expected: i64, state: &str) -> TestResult {
    assert_eq!(infra.database.number(FAILURES).await?, expected, "{state}");
    Ok(())
}

/// During a block, Infra refuses each password with the time that is left, rounded up, and sets no cookie.
async fn assert_blocked(infra: &Infra, passwords: &[&str]) -> TestResult {
    let block_end = infra.database.number_if_set(BLOCK_END).await?;
    let block_end = block_end.ok_or("no block")?;
    for (position, password) in passwords.iter().enumerate() {
        let before = infra.database.number(NOW).await?;
        let answer = infra.browser().sign_in(password).await?;
        let after = infra.database.number(NOW).await?;
        let expected = refused(429, "too_many_attempts");
        assert_eq!(refusal(&answer), expected, "password {position}");
        assert_eq!(answer.headers("set-cookie"), [""; 0]);
        let repeats_it = answer.body.contains(password);
        assert!(!repeats_it, "the answer has password {position}");
        let wait = answer.header("retry-after").ok_or("no Retry-After")?;
        let wait: i64 = wait.parse()?;
        let rounded_up = |milliseconds: i64| (milliseconds + 999).div_euclid(1000);
        let least = rounded_up(block_end - after - ROUNDING);
        let most = rounded_up(block_end - before + ROUNDING);
        let is_time_left = (least..=most).contains(&wait);
        assert!(is_time_left, "Retry-After {wait}, not {least} to {most}");
    }
    Ok(())
}

async fn assert_not_blocked(infra: &Infra, state: &str) -> TestResult {
    let now = infra.database.number(NOW).await?;
    let block_end = infra.database.number_if_set(BLOCK_END).await?;
    assert!(block_end.is_none_or(|end| end <= now), "a block {state}");
    Ok(())
}

#[tokio::test]
async fn container_wrong_passwords_slow_down_and_then_block() -> TestResult {
    let infra = Infra::start("attempts").await?;
    let password = infra.set_password()?;
    let mut refusals = Vec::new();

    for failure in 1..=10_i64 {
        let before = infra.database.number(NOW).await?;
        // Failure 9 comes from 20 requests at the same time. Only one of them may get a check of its password.
        let requests = if failure == 9 { PARALLEL } else { 1 };
        let answers = wrong_attempts(&infra, requests).await?;
        let after = infra.database.number(NOW).await?;

        let mut said: Vec<_> = answers.iter().map(refusal).collect();
        said.sort_unstable();
        let mut expected = vec![refused(429, "too_many_attempts"); requests - 1];
        expected.insert(0, refused(401, "sign_in_refused"));
        assert_eq!(said, expected, "failure {failure}");
        for answer in answers {
            assert_eq!(answer.headers("set-cookie"), [""; 0], "{failure}");
            if answer.status == 401 {
                refusals.push(answer.body);
            }
        }
        assert_failures(&infra, failure, "each failure counts one time").await?;

        let wait = usize::try_from(failure - 3).ok().map(|place| WAITS[place]);
        let Some(wait) = wait else {
            assert_not_blocked(&infra, "after one or two failures").await?;
            continue;
        };
        // The block began between the two readings of the clock, so its length is between these two.
        let block_end = infra.database.number_if_set(BLOCK_END).await?;
        let block_end = block_end.ok_or(format!("no block after failure {failure}"))?;
        let (least, most) = (block_end - after, block_end - before);
        let is_planned = least - ROUNDING <= wait * 1000 && wait * 1000 <= most + ROUNDING;
        assert!(
            is_planned,
            "failure {failure}: not {wait} s, but from {least} to {most} ms"
        );

        if wait < 40 {
            infra.database.change(EXTEND_BLOCK).await?;
        }
        // Also the correct password, or a block would tell an attacker that a guess was correct.
        assert_blocked(&infra, &[&wrong_password(), &password]).await?;
        assert_failures(&infra, failure, "a refused attempt does not count").await?;
        infra.database.change(END_BLOCK).await?;
    }
    refusals.dedup();
    assert_eq!(refusals.len(), 1, "each refusal has the same body");
    // Each wrong password begins with this text.
    let wrong = "a-wrong-password";
    let repeats_it = refusals[0].contains(wrong);
    assert!(!repeats_it, "the refusal has the password");

    let after_the_block = wrong_attempts(&infra, 1).await?;
    assert_eq!(
        refusal(&after_the_block[0]),
        refused(401, "sign_in_refused")
    );
    assert_failures(&infra, 1, "the count starts again after the 15 minutes").await?;

    // Attempt 3 is the correct password. Infra counted it before the check, and the block of that count must not stay.
    wrong_attempts(&infra, 1).await?;
    assert_failures(&infra, 2, "before the correct password").await?;
    let first = signed_in_browser(&infra, &password).await?;
    assert_failures(&infra, 0, "a sign-in starts the count again").await?;
    assert_not_blocked(&infra, "after a sign-in").await?;
    let second = signed_in_browser(&infra, &password).await?;
    assert_failures(&infra, 0, "after a second sign-in").await?;

    for failure in 1..=3 {
        wrong_attempts(&infra, 1).await?;
        assert_failures(&infra, failure, "before the command").await?;
    }
    infra.database.change(EXTEND_BLOCK).await?;
    assert_blocked(&infra, &[&password]).await?;
    let newer = infra.set_password()?;
    assert_failures(&infra, 0, "the command starts the count again").await?;
    assert_not_blocked(&infra, "after the command").await?;
    let third = signed_in_browser(&infra, &newer).await?;

    let secrets = secrets(&[&password, &newer, wrong], &[&first, &second, &third]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Another password takes the place of the account's one directly after Infra read the hash for its check.
const REPLACE_AFTER_THE_COUNT: &str = "
    CREATE FUNCTION access.replace_password() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        UPDATE access.local_accounts SET password_hash = sha256(password_hash);
        RETURN NULL;
    END $$;
    CREATE TRIGGER replace_password AFTER UPDATE ON access.local_accounts
        FOR EACH ROW WHEN (new.failed_attempts > old.failed_attempts)
        EXECUTE FUNCTION access.replace_password();";

const PLANTED_REPLACEMENT: Exception = Exception {
    table: "access.local_accounts",
    change: "UPDATE",
    columns: &["password_hash"],
    reason: "the trigger of this test replaces the hash on the connection of the Server",
};

#[tokio::test]
async fn container_a_password_that_changes_during_its_check_starts_no_session() -> TestResult {
    let infra = Infra::start("replaced").await?;
    let password = infra.set_password()?;
    sqlx::raw_sql(REPLACE_AFTER_THE_COUNT)
        .execute(&infra.database.pool)
        .await?;
    guard::permit(&infra.database.pool, &PLANTED_REPLACEMENT).await?;
    let answer = infra.browser().sign_in(&password).await?;
    assert_eq!(refusal(&answer), refused(401, "sign_in_refused"));
    assert_eq!(answer.headers("set-cookie"), [""; 0]);
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 0);
    assert_failures(&infra, 1, "the old password does not start the count again").await?;
    infra.stop_without_a_secret_in_the_log(&[password]).await
}

/// The block ends directly after Infra refused the attempt, so before Infra reads the time that is left.
/// NOTE: the condition keeps the change of the function itself from starting it again.
const END_BLOCK_AFTER_THE_REFUSAL: &str = "
    CREATE FUNCTION access.end_block() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
        UPDATE access.local_accounts SET blocked_until = now() - interval '1 minute';
        RETURN NULL;
    END $$;
    CREATE TRIGGER end_block AFTER UPDATE ON access.local_accounts
        FOR EACH STATEMENT WHEN (pg_trigger_depth() = 0)
        EXECUTE FUNCTION access.end_block();";

#[tokio::test]
async fn container_a_block_that_just_ended_gives_1_second() -> TestResult {
    let infra = Infra::start("just_ended").await?;
    let password = infra.set_password()?;
    infra.database.change(EXTEND_BLOCK).await?;
    sqlx::raw_sql(END_BLOCK_AFTER_THE_REFUSAL)
        .execute(&infra.database.pool)
        .await?;
    let answer = infra.browser().sign_in(&password).await?;
    assert_eq!(refusal(&answer), refused(429, "too_many_attempts"));
    assert_eq!(answer.header("retry-after"), Some("1"));
    infra.stop_without_a_secret_in_the_log(&[password]).await
}
