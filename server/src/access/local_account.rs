//! The local account in PostgreSQL: its password, the count of failed attempts and the sign-in.

use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

use super::password::{self, Hash};
use super::sessions::{self, Session};
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person};

/// Counts the attempt before the check of its password, so that parallel requests cannot go around the limit.
/// NOTE: after failure 10 and its block, the same statement starts the count again.
const COUNT_ATTEMPT: &str = "UPDATE access.local_accounts SET
        failed_attempts = CASE WHEN failed_attempts >= 10 THEN 1 ELSE failed_attempts + 1 END,
        blocked_until = CASE
            WHEN failed_attempts BETWEEN 2 AND 8
                THEN now() + interval '1 second' * power(2, failed_attempts - 2)
            WHEN failed_attempts = 9 THEN now() + interval '15 minutes'
        END
    WHERE blocked_until IS NULL OR blocked_until <= now()
    RETURNING id, password_salt, password_hash";

/// NULL and a block that just ended also give 1 second.
const SECONDS_LEFT: &str =
    "SELECT greatest(1, ceil(extract(epoch FROM blocked_until - now())))::bigint
    FROM access.local_accounts";

struct Attempt {
    account: Uuid,
    stored: Hash,
}

pub async fn has_password(pool: &PgPool) -> Result<bool, Error> {
    let question = "SELECT EXISTS (SELECT FROM access.local_accounts)";
    in_time(sqlx::query_scalar(question).fetch_one(pool)).await
}

/// Starts a session when the password is correct. Gives its secret, which only the browser keeps.
pub async fn sign_in(
    pool: &PgPool,
    password: String,
    session_before: Option<&str>,
) -> Result<(String, Session), Error> {
    let Attempt { account, stored } = in_time(count_attempt(pool)).await??;
    let (is_correct, stored) = password::check(password, stored).await?;
    if !is_correct {
        return Err(Error::SignInRefused);
    }
    let secret = sessions::new_secret()?;
    let starting = start_session(pool, account, &stored, &secret, session_before);
    let session = in_time(starting).await?.ok_or(Error::SignInRefused)?;
    Ok((secret, session))
}

/// The inner error is a refusal, which needs no check of the password.
async fn count_attempt(pool: &PgPool) -> sqlx::Result<Result<Attempt, Error>> {
    let counted: Option<(Uuid, Vec<u8>, Vec<u8>)> =
        sqlx::query_as(COUNT_ATTEMPT).fetch_optional(pool).await?;
    if let Some((account, salt, hash)) = counted {
        let stored = Hash { salt, hash };
        return Ok(Ok(Attempt { account, stored }));
    }
    let seconds_left: Option<i64> = sqlx::query_scalar(SECONDS_LEFT)
        .fetch_optional(pool)
        .await?;
    Ok(Err(match seconds_left {
        Some(seconds) => Error::TooManyAttempts { seconds },
        None => Error::NoPassword,
    }))
}

/// Gives no session when the command replaced the password after the check.
async fn start_session(
    pool: &PgPool,
    account: Uuid,
    checked: &Hash,
    secret: &str,
    session_before: Option<&str>,
) -> Result<Option<Session>, Error> {
    let mut transaction = pool.begin().await?;
    // NOTE: first, because `save` changes this row before it ends the sessions. So one of the two waits.
    let unblocked = sqlx::query(
        "UPDATE access.local_accounts SET failed_attempts = 0, blocked_until = NULL
         WHERE id = $1 AND password_hash = $2",
    )
    .bind(account)
    .bind(&checked.hash)
    .execute(&mut *transaction)
    .await?;
    if unblocked.rows_affected() == 0 {
        return Ok(None);
    }
    let session = sessions::replace(&mut transaction, account, secret, session_before).await?;
    let person = session.person();
    history::record(&mut transaction, Action::SignIn, person, Outcome::Done).await?;
    transaction.commit().await?;
    Ok(Some(session))
}

/// Gives the account a new random password and ends its sessions. The caller must show the password.
pub async fn set_password(connection: &mut PgConnection) -> Result<String, Error> {
    let password = password::random()?;
    let hash = password::hash(password.clone()).await?;
    in_time(save(connection, &hash)).await?;
    Ok(password)
}

async fn save(connection: &mut PgConnection, hash: &Hash) -> Result<(), Error> {
    let mut transaction = connection.begin().await?;
    let account: Uuid = sqlx::query_scalar(
        "INSERT INTO access.local_accounts (id, password_salt, password_hash) VALUES ($1, $2, $3)
         ON CONFLICT ((true)) DO UPDATE
         SET password_salt = excluded.password_salt, password_hash = excluded.password_hash,
             password_set_at = now(), failed_attempts = 0, blocked_until = NULL
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(&hash.salt)
    .bind(&hash.hash)
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM access.sessions WHERE local_account_id = $1")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    let person = Person::HostCommand;
    history::record(&mut transaction, Action::PasswordSet, person, Outcome::Done).await?;
    Ok(transaction.commit().await?)
}
