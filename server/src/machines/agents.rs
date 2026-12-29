//! The Agents that joined: the check of their identity and of their session at each request, and the renewal of their certificate.

use infra_protocol::RenewalAnswer;
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use super::certificates::OpenAuthority;
use super::client_certificate::{AgentName, ClientCertificate};
use super::{Error, in_time};

const IDENTITY: &str =
    "SELECT machine_id, revoked_at IS NOT NULL, conflict_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3";
// NOTE: not `FOR KEY SHARE`, which does not wait for an UPDATE.
const SHARED_IDENTITY: &str =
    "SELECT machine_id, revoked_at IS NOT NULL, conflict_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3 FOR SHARE";
const LOCKED_IDENTITY: &str =
    "SELECT machine_id, revoked_at IS NOT NULL, conflict_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3 FOR NO KEY UPDATE";
const IS_NEWEST: &str = "SELECT replaced_at IS NULL FROM machines.agent_sessions
    WHERE identity_id = $1 AND id = $2";

/// Gives the Machine of this certificate. Its ID, generation and key must be those of one row without an end or a conflict.
/// NOTE: it holds no database connection after its answer, because a request for work then waits for a minute.
pub async fn identify(pool: &PgPool, shown: &ClientCertificate) -> Result<Uuid, Error> {
    let (machine, _) = in_time(find(pool, IDENTITY, shown)).await?;
    Ok(machine)
}

/// The same question again for a request that has its number, after a wait. Its session must still be the newest one.
pub async fn identify_newest(
    pool: &PgPool,
    shown: &ClientCertificate,
    session: Uuid,
) -> Result<(), Error> {
    let answer = async {
        let (machine, name) = find(pool, IDENTITY, shown).await?;
        check_newest(pool, machine, name, session).await
    };
    in_time(answer).await
}

/// The same question in the transaction of a change of the Agent. Until its end, a revocation, a conflict and a newer session wait.
/// NOTE: call it as the last step before the commit, so that none of them waits for the change itself.
pub async fn confirm(
    connection: &mut PgConnection,
    shown: &ClientCertificate,
    session: Uuid,
) -> Result<(), Error> {
    let (machine, name) = find(&mut *connection, SHARED_IDENTITY, shown).await?;
    // NOTE: a second statement, because the first one reads each other table as it was before its wait for the lock.
    check_newest(connection, machine, name, session).await
}

/// Until the end of this transaction, each other request of the identity waits.
pub async fn lock(
    connection: &mut PgConnection,
    shown: &ClientCertificate,
) -> Result<(Uuid, AgentName), Error> {
    find(connection, LOCKED_IDENTITY, shown).await
}

async fn check_newest(
    database: impl PgExecutor<'_>,
    machine: Uuid,
    name: AgentName,
    session: Uuid,
) -> Result<(), Error> {
    let is_newest = sqlx::query_scalar(IS_NEWEST)
        .bind(name.identity)
        .bind(session);
    let is_newest: Option<bool> = is_newest.fetch_optional(database).await?;
    match is_newest {
        Some(true) => Ok(()),
        Some(false) => {
            tracing::info!(%machine, "an Agent opened a newer session during this request");
            Err(Error::SessionReplaced)
        }
        None => {
            tracing::info!(%machine, "Infra lost the session of an Agent during this request");
            Err(Error::SessionUnknown)
        }
    }
}

async fn find(
    database: impl PgExecutor<'_>,
    question: &'static str,
    shown: &ClientCertificate,
) -> Result<(Uuid, AgentName), Error> {
    if let Some(name) = shown.name {
        let identity = sqlx::query_as(question)
            .bind(name.identity)
            .bind(name.generation)
            .bind(&shown.public_key);
        let identity: Option<(Uuid, bool, bool)> = identity.fetch_optional(database).await?;
        match identity {
            Some((machine, false, false)) => return Ok((machine, name)),
            Some((machine, true, _)) => {
                tracing::warn!(%machine, "Infra refused an Agent that somebody revoked");
                return Err(Error::IdentityRevoked);
            }
            Some((machine, false, true)) => {
                tracing::warn!(%machine, "Infra refused an Agent whose identity two Agents use");
                return Err(Error::IdentityConflict);
            }
            None => {}
        }
    }
    let name = shown.name.map(|name| name.uri()).unwrap_or_default();
    tracing::warn!(name, "Infra does not know the identity of an Agent");
    Err(Error::IdentityUnknown)
}

/// A new certificate for the same key and identity. It writes no row, so a lost answer costs nothing.
pub fn renew(
    authority: &OpenAuthority,
    machine: Uuid,
    shown: &ClientCertificate,
) -> Result<RenewalAnswer, Error> {
    let certificate = authority.renew(shown)?;
    tracing::info!(%machine, "an Agent has a new certificate");
    Ok(RenewalAnswer { certificate })
}

#[cfg(test)]
mod tests;
