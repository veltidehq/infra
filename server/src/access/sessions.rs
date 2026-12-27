//! Sessions in PostgreSQL. Only the browser has the secret of one; the database has its SHA-256.

use aws_lc_rs::{digest, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::permissions::{Permission, Role};
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person, Scope};

/// The session of a request, as the API shows it.
#[derive(Clone, Serialize)]
pub struct Session {
    account: Account,
    roles: Vec<Role>,
    is_recent: bool,
    #[serde(skip)]
    token_hash: Vec<u8>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Account {
    Local,
}

impl Session {
    fn of_the_local_account(is_recent: bool, token_hash: Vec<u8>) -> Self {
        Self {
            account: Account::Local,
            roles: vec![Role::Administrator],
            is_recent,
            token_hash,
        }
    }

    /// This person, as an entry of the History names it.
    pub fn person(&self) -> Person {
        match self.account {
            Account::Local => Person::LocalAccount,
        }
    }

    /// The Machines that this person can reach. Each Role now reaches all of them.
    pub fn scope(&self) -> Scope {
        Scope::all_machines()
    }

    pub fn permits(&self, permission: Permission) -> bool {
        let has_it = |role: &Role| role.permissions().contains(&permission);
        self.roles.iter().any(has_it)
    }

    /// Whether the password entry was in the last 15 minutes, by the clock of the database.
    pub fn is_recent(&self) -> bool {
        self.is_recent
    }

    /// A session without a database, for the tests of the access check.
    #[cfg(test)]
    pub fn planted(roles: Vec<Role>, is_recent: bool) -> Self {
        Self {
            roles,
            ..Self::of_the_local_account(is_recent, hash("a-secret"))
        }
    }
}

fn hash(secret: &str) -> Vec<u8> {
    let hash = digest::digest(&digest::SHA256, secret.as_bytes());
    hash.as_ref().to_vec()
}

/// 256 random bits as 43 signs.
pub fn new_secret() -> Result<String, Error> {
    let mut secret = [0; 32];
    rand::fill(&mut secret).map_err(|_| Error::Random)?;
    Ok(URL_SAFE_NO_PAD.encode(secret))
}

/// Starts a session, and ends the one that the same browser had. Also removes the ended ones, which no read does.
pub async fn replace(
    transaction: &mut PgConnection,
    account: Uuid,
    secret: &str,
    session_before: Option<&str>,
) -> sqlx::Result<Session> {
    sqlx::query("DELETE FROM access.sessions WHERE expires_at <= now() OR token_hash = $1")
        .bind(session_before.map(hash))
        .execute(&mut *transaction)
        .await?;
    let token_hash = hash(secret);
    sqlx::query(
        "INSERT INTO access.sessions (id, local_account_id, token_hash, expires_at)
         VALUES ($1, $2, $3, now() + interval '12 hours')",
    )
    .bind(Uuid::now_v7())
    .bind(account)
    .bind(&token_hash)
    .execute(transaction)
    .await?;
    Ok(Session::of_the_local_account(true, token_hash))
}

/// The session with this secret, if it did not end.
pub async fn find(pool: &PgPool, secret: &str) -> Result<Option<Session>, Error> {
    let token_hash = hash(secret);
    let is_recent = sqlx::query_scalar(
        "SELECT signed_in_at > now() - interval '15 minutes' FROM access.sessions
         WHERE token_hash = $1 AND expires_at > now()",
    )
    .bind(&token_hash)
    .fetch_optional(pool);
    let is_recent: Option<bool> = in_time(is_recent).await?;
    Ok(is_recent.map(|is_recent| Session::of_the_local_account(is_recent, token_hash)))
}

pub async fn end(pool: &PgPool, session: &Session) -> Result<(), Error> {
    in_time(delete(pool, session)).await
}

/// Without a row, another request ended the session a moment before, and that one has the entry.
async fn delete(pool: &PgPool, session: &Session) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let ended = sqlx::query("DELETE FROM access.sessions WHERE token_hash = $1")
        .bind(&session.token_hash)
        .execute(&mut *transaction)
        .await?;
    if ended.rows_affected() > 0 {
        let person = session.person();
        history::record(&mut transaction, Action::SignOut, person, Outcome::Done).await?;
    }
    Ok(transaction.commit().await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_secret_has_256_random_bits() {
        // Each bit that was 1 one time, and each bit that was 0 one time.
        let (mut ones, mut zeros) = ([0_u8; 32], [0_u8; 32]);
        for _ in 0..100 {
            let secret = URL_SAFE_NO_PAD.decode(new_secret().unwrap()).unwrap();
            assert_eq!(secret.len(), 32);
            for (place, byte) in secret.into_iter().enumerate() {
                ones[place] |= byte;
                zeros[place] |= !byte;
            }
        }
        // A bit that is not random has the same value each time.
        assert_eq!((ones, zeros), ([0xff; 32], [0xff; 32]));
    }

    #[test]
    fn the_database_gets_the_sha_256_of_a_secret() {
        // The first example of FIPS 180-4.
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let hash: String = hash("abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hash, expected);
    }

    #[test]
    fn the_local_account_is_always_an_administrator() {
        for is_recent in [true, false] {
            let session = Session::of_the_local_account(is_recent, Vec::new());
            let expected =
                json!({"account": "local", "roles": ["administrator"], "is_recent": is_recent});
            assert_eq!(json!(session), expected);
            let permissions = Role::Administrator.permissions();
            assert!(permissions.iter().all(|one| session.permits(*one)));
        }
    }
}
